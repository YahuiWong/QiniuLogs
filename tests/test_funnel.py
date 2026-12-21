"""Funnel cross-check: sequential stages + evidence matrix + cause combos."""

from collections import Counter

from qiniu_logs.dimensions import AnalysisConfig, evaluate
from qiniu_logs.funnel import build_funnel
from qiniu_logs.profile import IPProfile

CFG = AnalysisConfig(threshold=50)  # min_score stays 40


def _prof(ip, font=0, doc=0, other=0, refs=None, uas=None, statuses=None,
          hours=None, top_paths=None):
    p = IPProfile(ip=ip)
    p.total = font + doc + other
    p.classes = Counter({k: v for k, v in
                         {"font": font, "doc": doc, "other": other}.items() if v})
    if refs:
        p.referers = Counter(refs)
    if uas:
        p.uas = Counter(uas)
    if statuses:
        p.statuses = Counter(statuses)
    if hours:
        p.hours = Counter(hours)
    if top_paths:
        p.top_paths = Counter(top_paths)
    return p


def _synthetic():
    spread = {h: 2 for h in range(24)}
    return {
        # A: pure hotlinker — scraper UA, no referer, spread paths
        "9.9.9.9": _prof("9.9.9.9", font=100, refs={"none": 100},
                         uas={"scraper": 100}, statuses={"200": 100}, hours=spread,
                         top_paths={"/f.woff2": 40, "/g.woff2": 30, "/h.css": 30}),
        # B: hotlinker behind a real browser UA (external referer) — fails F5
        "8.8.8.8": _prof("8.8.8.8", font=80, refs={"external": 80},
                         uas={"browser": 80}, statuses={"200": 80}, hours=spread,
                         top_paths={"/f.woff2": 80}),
        # C: heavy real user — fonts+docs interleaved, internal referer
        "7.7.7.7": _prof("7.7.7.7", font=60, doc=60, refs={"internal": 60},
                         uas={"browser": 120}, statuses={"200": 120},
                         hours={h: 5 for h in range(24)},
                         top_paths={f"/p{i}": 5 for i in range(24)}),
        # D: below the volume gate (score would be high — gate is hard)
        "6.6.6.6": _prof("6.6.6.6", font=30, refs={"none": 30},
                         uas={"scraper": 30}, statuses={"200": 30}),
        # E: docs only
        "5.5.5.5": _prof("5.5.5.5", doc=100, uas={"browser": 100},
                         statuses={"200": 100}),
        # F: one stray request
        "4.4.4.4": _prof("4.4.4.4", other=1, uas={"browser": 1}, statuses={"200": 1}),
    }


def _run():
    profiles = _synthetic()
    verdicts = {ip: evaluate(p, CFG) for ip, p in profiles.items()}
    return profiles, verdicts, build_funnel(profiles, verdicts, CFG)


def test_funnel_stages():
    _, _, f = _run()
    stages = {s["id"]: s["ips"] for s in f["stages"]}
    assert stages == {"F0": 6, "F1": 4, "F2": 3, "F3": 2, "F4": 2, "F5": 1}
    # D passes F1 but fails the gate; C passes F2 but fails F3 (has doc context);
    # B passes F4 but fails F5 (browser UA)
    assert f["stage_membership"]["F1"] == ["9.9.9.9", "8.8.8.8", "7.7.7.7", "6.6.6.6"]
    assert f["stage_membership"]["F2"] == ["9.9.9.9", "8.8.8.8", "7.7.7.7"]
    assert f["stage_membership"]["F3"] == ["9.9.9.9", "8.8.8.8"]
    assert f["stage_membership"]["F5"] == ["9.9.9.9"]
    # stage request/byte totals track the members
    f0 = f["stages"][0]
    assert f0["requests"] == 100 + 80 + 120 + 30 + 100 + 1
    assert f0["drop_pct"] is None  # first stage has no drop


def test_flagged_row_and_evidence_matrix():
    _, _, f = _run()
    fr = f["flagged_row"]
    assert fr["id"] == "★"
    assert fr["ips"] == 2  # A (75) and B (75); C scores 0
    m = f["evidence_matrix"]
    assert m["no_html_context"] == 2      # A, B
    assert m["static_dominant"] == 2      # A, B
    assert m["external_referer"] == 1     # B only
    assert m["no_referer"] == 1           # A only
    assert m["bot_ua"] == 1               # A only
    assert m["single_target"] == 1        # B only
    assert m["burst"] == 0
    assert m["probe_404"] == 0 and m["blocked_403"] == 0


def test_cause_combos():
    _, _, f = _run()
    combos = {tuple(c["combo"]): c for c in f["cause_combos"]}
    assert set(combos) == {
        ("bot_ua", "no_html_context", "no_referer", "static_dominant"),
        ("external_referer", "no_html_context", "single_target", "static_dominant"),
    }
    assert all(c["ips"] == 1 for c in combos.values())
    key = ("bot_ua", "no_html_context", "no_referer", "static_dominant")
    assert combos[key]["example_ip"] == "9.9.9.9"