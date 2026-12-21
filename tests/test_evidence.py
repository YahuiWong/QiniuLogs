"""Evidence chain: row lookup, funnel recompute, dimension alignment,
raw re-scan + cross-check, digest, rendering."""

from qiniu_logs.classify import referer_class, ua_class
from qiniu_logs.dimensions import AnalysisConfig, evaluate
from qiniu_logs.evidence import (
    cross_check,
    digest_rows,
    dimension_report,
    find_row,
    funnel_path,
    peer_ips,
    profile_lines,
    raw_scan,
    render_chain,
)
from qiniu_logs.logparse import parse_line
from qiniu_logs.profile import IPProfile

DOMAINS = frozenset({"blog.yahui.wang"})
FONT = "/lib/font-awesome/fonts/fontawesome-webfont.woff2"
DAY_TS = "18/Dec/2026"


def _entry(ip, path=FONT, host="blog.yahui.wang", *, status=200, size=80000,
           hour=8, minute=30, ref="-", ua="curl/8.4.0"):
    return parse_line(
        f'{ip} MISS 1 [{DAY_TS}:{hour:02d}:{minute:02d}:07 +0800] '
        f'"GET https://{host}{path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'
    )


def _hotlink_profile():
    """60 font hits, one path, hour 3 burst, curl, no referer → flagged."""
    p = IPProfile(ip="203.0.113.66")
    for i in range(60):
        hour = 3 if i < 52 else 8 + (i % 6)
        e = _entry("203.0.113.66", hour=hour)
        p.record(e, referer_class(e.referer, DOMAINS), ua_class(e.user_agent), e.ts)
    return p


def _row_and_data():
    p = _hotlink_profile()
    v = evaluate(p, AnalysisConfig(threshold=50))
    row = v.to_row(p, ("font", "css", "js", "img"))
    data = {
        "day": "2026-12-18",
        "config": {"threshold": 50, "min_score": 40},
        "domains": {
            "blog.yahui.wang": {
                "flagged_ips": [row],
                "top_ips": [row],
                "funnel": {"stage_membership": {}},
            },
        },
    }
    return data, row


class TestFindRow:
    def test_finds_flagged(self):
        data, row = _row_and_data()
        dom, found = find_row(data, "203.0.113.66")
        assert dom == "blog.yahui.wang"
        assert found is row

    def test_domain_filter(self):
        data, _ = _row_and_data()
        assert find_row(data, "203.0.113.66", domain="blog.yahui.wang") is not None
        assert find_row(data, "203.0.113.66", domain="docs.yahui.wang") is None

    def test_miss(self):
        data, _ = _row_and_data()
        assert find_row(data, "9.9.9.9") is None


class TestFunnelPath:
    def test_full_path_and_star(self):
        _, row = _row_and_data()
        stages, starred = funnel_path(row, {"threshold": 50, "min_score": 40})
        assert all(ok for _, _, ok in stages)  # F0..F5 all survived
        assert starred
        ids = [sid for sid, _, _ in stages]
        assert ids == ["F0", "F1", "F2", "F3", "F4", "F5"]

    def test_drop_point(self):
        row = {"total": 30, "gate_total": 25, "score": 0, "flags": []}
        stages, starred = funnel_path(row, {"threshold": 20, "min_score": 40})
        ok = {sid: member for sid, _, member in stages}
        assert ok["F2"] and not ok["F3"]
        assert not starred
        drop = next(f"{sid} {desc}" for sid, desc, m in stages if not m)
        assert drop.startswith("F3")


class TestDimensionReport:
    def test_flags_reasons_evidence_aligned(self):
        _, row = _row_and_data()
        dims = {d["id"]: d for d in dimension_report(row)}
        fired = {k for k, d in dims.items() if d["fired"]}
        assert fired == {"no_html_context", "static_dominant", "no_referer",
                         "bot_ua", "single_target", "burst"}
        # reason alignment: each fired dim carries ITS OWN reason text
        assert "0 doc requests" in dims["no_html_context"]["reason"]
        assert "none 60/60" in dims["no_referer"]["reason"]
        assert "UA bot/scraper/empty 60/60" in dims["bot_ua"]["reason"]
        # evidence key mapping (evaluate order d1..d9, not weights order)
        assert dims["no_referer"]["evidence"] == {"none": 60, "static_refs": 60}
        assert dims["no_html_context"]["evidence"]["mode"] == "no_doc"
        assert dims["burst"]["evidence"]["hour"] == 3
        # unfired dims: external_referer (no external refs), probe_404, blocked_403
        assert not dims["external_referer"]["fired"]
        assert dims["external_referer"]["reason"] == ""


class TestDigestAndPeers:
    def test_digest_sorted_with_domain(self):
        data, row = _row_and_data()
        other = {**row, "ip": "198.51.100.23", "score": 75, "gate_total": 80}
        data["domains"]["www.yahui.wang"] = {"flagged_ips": [other], "top_ips": []}
        rows = digest_rows(data)
        assert [r["ip"] for r in rows] == ["203.0.113.66", "198.51.100.23"]  # 85 > 75
        assert rows[0]["_domain"] == "blog.yahui.wang"
        assert rows[1]["_domain"] == "www.yahui.wang"

    def test_peers_share_signature(self):
        data, row = _row_and_data()
        twin = {**row, "ip": "5.5.5.5", "flags": list(row["flags"])}
        data["domains"]["blog.yahui.wang"]["flagged_ips"].append(twin)
        assert peer_ips(data, row) == ["5.5.5.5"]


class TestRawScan:
    def _lines(self):
        lines = []
        for i in range(60):
            hour = 3 if i < 52 else 8 + (i % 6)
            e = _entry("203.0.113.66", hour=hour)
            lines.append(
                f'203.0.113.66 MISS 1 [{DAY_TS}:{hour:02d}:30:07 +0800] '
                f'"GET https://blog.yahui.wang{FONT} HTTP/1.1" 200 80000 "-" "curl/8.4.0"'
            )
        # decoys that must NOT match
        lines.append(
            f'8.8.8.8 MISS 1 [{DAY_TS}:10:00:00 +0800] '
            f'"GET https://blog.yahui.wang{FONT} HTTP/1.1" 200 100 "-" "curl/8.4.0"'
        )
        lines.append("203.0.113.660 MISS 1 [...] not-a-real-match")  # prefix trap
        lines.append("garbage line here now")
        return lines

    def test_raw_scan_filters_and_counts(self):
        raw = raw_scan([{"url": "https://fake"}], lambda u: iter(self._lines()),
                       "203.0.113.66", DOMAINS)
        assert raw["count"] == 60
        assert raw["bytes_sent"] == 60 * 80000
        assert raw["classes"]["font"] == 60
        assert raw["statuses"]["200"] == 60
        assert raw["referers"]["none"] == 60
        assert raw["uas"]["scraper"] == 60
        assert raw["hours"][3] == 52
        assert len(raw["samples"]) <= 7
        assert all(s.startswith("203.0.113.66 ") for s in raw["samples"])

    def test_cross_check_anchors_to_row(self):
        """The chain's anchor: raw-line stats == report row stats."""
        data, row = _row_and_data()
        raw = raw_scan([{"url": "https://fake"}], lambda u: iter(self._lines()),
                       "203.0.113.66", DOMAINS)
        checks = cross_check(raw, row)
        bad = [c for c in checks if not c[1]]
        assert not bad, bad

    def test_cidr_filter(self):
        raw = raw_scan([{"url": "https://fake"}], lambda u: iter(self._lines()),
                       "203.0.113.0/24", DOMAINS)
        assert raw["count"] == 60  # .660 trap: not a valid address → skipped


class TestRender:
    def test_chain_sections(self):
        data, row = _row_and_data()
        text = render_chain(data, "blog.yahui.wang", row, data["config"])
        for marker in ("[1] verdict", "[2] funnel", "[3] dimensions",
                       "[4] profile", "[5] combo"):
            assert marker in text
        assert "█" in text  # bars rendered
        assert "score 95/100" in text  # 30+15+15+15+10+10 (burst fires: 52/60 in hour 3)

    def test_chain_with_raw_section(self):
        data, row = _row_and_data()
        lines = TestRawScan()._lines()
        raw = raw_scan([{"url": "https://fake"}], lambda u: iter(lines),
                       "203.0.113.66", DOMAINS)
        text = render_chain(data, "blog.yahui.wang", row, data["config"], raw=raw)
        assert "[6] raw proof" in text
        assert "cross-check: ✓ all" in text
        assert "| 203.0.113.66 MISS 1" in text

    def test_profile_lines_shape(self):
        _, row = _row_and_data()
        out = profile_lines(row)
        joined = "\n".join(out)
        assert "classes" in joined and "statuses" in joined
        assert "referers (static-class scoped" in joined
        assert "hour histogram" in joined
        assert "first_static=" in joined