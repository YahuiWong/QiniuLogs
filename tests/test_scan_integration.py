"""End-to-end scan over a fake in-memory gz log file + push candidate building."""

import gzip
import io
import json

from qiniu_logs.analyze import scan_day
from qiniu_logs.cli import build_candidates
from qiniu_logs.dimensions import AnalysisConfig

DAY = "2026-02-13"
DOMAIN = "blog.yahui.wang"
BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
              "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")


def _line(ip, url, *, status=200, size=100, hour=8, ref="-", ua="curl/8.0"):
    return (f'{ip} MISS 1 [13/Feb/2026:{hour:02d}:30:00 +0800] '
            f'"GET {url} HTTP/1.1" {status} {size} "{ref}" "{ua}"')


def _gz(lines):
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(("\n".join(lines) + "\n").encode())
    return buf.getvalue()


class FakeFusion:
    """Duck-typed FusionClient over one in-memory gz file."""

    def __init__(self, lines):
        self._payload = _gz(lines)

    def list_logs(self, day, domains):
        return {DOMAIN: [{
            "name": f"v2/{DOMAIN}_{day}-00.gz", "size": len(self._payload),
            "url": "https://fake.example/log.gz", "md5": "x", "mtime": 0,
            "domain": DOMAIN,
        }]}

    def stream_lines(self, url):
        return iter(gzip.decompress(self._payload).decode().splitlines())

    def close(self):
        pass


def _fixture_lines():
    lines = []
    # 9.9.9.9 — hotlinker: 60 font hits, one path, spread over all hours,
    # curl UA, no referer
    for i in range(60):
        lines.append(_line("9.9.9.9", f"https://{DOMAIN}/fonts/x.woff2",
                           size=5000, hour=i % 24))
    # 8.8.8.8 — heavy real user: 25 fonts (internal referer, browser UA,
    # spread hours 9-16) + 5 docs at hour 7 (doc BEFORE static)
    for i in range(25):
        lines.append(_line("8.8.8.8", f"https://{DOMAIN}/fonts/x{i}.woff2",
                           size=500, hour=9 + (i % 8),
                           ref=f"https://{DOMAIN}/post/1", ua=BROWSER_UA))
    for path in ["/", "/post/1", "/post/2", "/post/3", "/post/4"]:
        lines.append(_line("8.8.8.8", f"https://{DOMAIN}{path}",
                           size=100, hour=7, ua=BROWSER_UA))
    # 7.7.7.7 — doc-only visitor (below the gate)
    for path in ["/about", "/post/9", "/feed"]:
        lines.append(_line("7.7.7.7", f"https://{DOMAIN}{path}",
                           size=200, hour=10, ua=BROWSER_UA))
    lines.append("garbage line here now")  # unparseable (4 tokens, no quotes)
    return lines


def test_scan_day_end_to_end():
    fusion = FakeFusion(_fixture_lines())
    cfg = AnalysisConfig(threshold=20, min_score=40)
    report = scan_day(fusion, DAY, [DOMAIN], cfg, progress=lambda m: None)

    d = report["domains"][DOMAIN]
    assert d["line_count"] == 94
    assert d["parsed_lines"] == 93
    assert d["parse_failures"] == 1
    assert d["file_failures"] == 0
    assert d["file_count"] == 1
    assert d["ip_count"] == 3
    assert d["requests"] == 93
    assert d["gate_requests"] == 85  # 60 + 25 font requests
    assert d["bytes_sent"] == 60 * 5000 + 25 * 500 + 5 * 100 + 3 * 200

    stages = {s["id"]: s["ips"] for s in d["funnel"]["stages"]}
    assert stages == {"F0": 3, "F1": 2, "F2": 2, "F3": 1, "F4": 1, "F5": 1}
    assert d["funnel"]["flagged_row"]["ips"] == 1

    assert len(d["flagged_ips"]) == 1
    row = d["flagged_ips"][0]
    assert row["ip"] == "9.9.9.9"
    assert row["gate_total"] == 60
    assert row["score"] == 85  # 30+15+15+15+10
    assert set(row["flags"]) == {"no_html_context", "static_dominant", "no_referer",
                                 "bot_ua", "single_target"}
    assert row["reasons"]
    assert row["evidence"]["d1"]["mode"] == "no_doc"

    # top_ips ranked by gate volume
    assert [r["ip"] for r in d["top_ips"]] == ["9.9.9.9", "8.8.8.8", "7.7.7.7"]

    json.loads(json.dumps(report))  # fully JSON-serializable


def test_scan_day_subnet_flagged():
    fusion = FakeFusion(_fixture_lines())
    report = scan_day(fusion, DAY, [DOMAIN], AnalysisConfig(threshold=20),
                      progress=lambda m: None, subnet=24)
    d = report["domains"][DOMAIN]
    assert {r["ip"] for r in d["flagged_subnets"]} == {"9.9.9.0/24"}


def test_totals_across_domains():
    fusion = FakeFusion(_fixture_lines())
    report = scan_day(fusion, DAY, [DOMAIN, "www.yahui.wang"],
                      AnalysisConfig(threshold=20), progress=lambda m: None)
    # www.yahui.wang has no files in the fake listing
    assert report["domains"]["www.yahui.wang"]["file_count"] == 0
    assert report["totals"]["flagged"] == 1
    assert report["totals"]["requests"] == 93


class TestBuildCandidates:
    DATA = {
        "day": "2026-02-13",
        "config": {"threshold": 50, "min_score": 40},
        "domains": {DOMAIN: {"flagged_ips": [
            {"ip": "1.1.1.1", "gate_total": 60, "score": 70, "flags": ["a", "b"]},
            {"ip": "2.2.2.2", "gate_total": 55, "score": 45, "flags": ["c"]},
        ]}},
    }

    def test_default_order_by_score(self):
        c = build_candidates(self.DATA, DOMAIN, None, None, None)
        assert [ip for ip, _ in c] == ["1.1.1.1", "2.2.2.2"]

    def test_min_count_filter(self):
        c = build_candidates(self.DATA, DOMAIN, 60, None, None)
        assert [ip for ip, _ in c] == ["1.1.1.1"]

    def test_min_score_filter(self):
        c = build_candidates(self.DATA, DOMAIN, None, 50, None)
        assert [ip for ip, _ in c] == ["1.1.1.1"]

    def test_subnet_folds_into_cidrs(self):
        c = build_candidates(self.DATA, DOMAIN, None, None, 24)
        assert [ip for ip, _ in c] == ["1.1.1.0/24", "2.2.2.0/24"]
        row = dict(c)["1.1.1.0/24"]
        assert row["score"] == 70
        assert row["flags"] == ["a", "b"]

    def test_unknown_domain(self):
        assert build_candidates(self.DATA, "nope.example", None, None, None) == []