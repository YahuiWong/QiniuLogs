"""Dimension engine: D1-D9 flags + weighted score on synthetic profiles."""

from collections import Counter
from datetime import datetime, timedelta, timezone

from qiniu_logs.dimensions import DEFAULT_WEIGHTS, AnalysisConfig, evaluate
from qiniu_logs.profile import IPProfile

TZ = timezone(timedelta(hours=8))


def _prof(ip="1.2.3.4", font=0, css=0, doc=0, other=0, refs=None, uas=None,
          statuses=None, hours=None, top_paths=None, first_font=None, first_doc=None):
    p = IPProfile(ip=ip)
    p.total = font + css + doc + other
    p.classes = Counter({k: v for k, v in
                         {"font": font, "css": css, "doc": doc, "other": other}.items()
                         if v})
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
    if first_font:
        p.first_class_ts["font"] = first_font
    if first_doc:
        p.first_class_ts["doc"] = first_doc
    return p


class TestHotlinker:
    def test_pure_hotlinker_fires_six_dimensions(self):
        p = _prof(font=200, refs={"none": 200}, uas={"scraper": 200},
                  statuses={"200": 200}, hours={3: 190, 4: 10},
                  top_paths={"/fonts/x.woff2": 195})
        v = evaluate(p)
        assert set(v.flags) == {"no_html_context", "static_dominant", "no_referer",
                                "bot_ua", "single_target", "burst"}
        assert v.score == 95 == sum(DEFAULT_WEIGHTS[f] for f in v.flags)

    def test_static_first_ordering(self):
        """The user's example: first static request PRECEDES first doc request."""
        p = _prof(font=30, doc=5, refs={"none": 30}, uas={"scraper": 35},
                  statuses={"200": 35}, hours={h: 1 for h in range(24)},
                  top_paths={"/x.woff2": 30},
                  first_font=datetime(2026, 2, 13, 8, 0, tzinfo=TZ),
                  first_doc=datetime(2026, 2, 13, 14, 0, tzinfo=TZ))
        v = evaluate(p)
        assert "no_html_context" in v.flags
        assert v.evidence["d1"]["mode"] == "static_first"
        assert v.score == 70  # 30 + 15 + 15 + 10

    def test_doc_after_static_no_flag(self):
        """Browser ordering respected (doc first) -> no D1 even with static-heavy mix."""
        p = _prof(font=30, doc=5, refs={"internal": 30}, uas={"browser": 35},
                  statuses={"200": 35}, hours={h: 1 for h in range(24)},
                  first_font=datetime(2026, 2, 13, 14, 0, tzinfo=TZ),
                  first_doc=datetime(2026, 2, 13, 8, 0, tzinfo=TZ))
        v = evaluate(p)
        assert "no_html_context" not in v.flags

    def test_external_referer_hotlink(self):
        p = _prof(font=50, refs={"external": 40, "internal": 10},
                  uas={"browser": 50}, statuses={"200": 50},
                  hours={h: 2 for h in range(24)}, top_paths={"/f.woff2": 50})
        v = evaluate(p)
        assert "external_referer" in v.flags
        assert "no_referer" not in v.flags
        assert "no_html_context" in v.flags  # doc == 0
        assert v.score == 75  # 30 + 15 + 20 + 10


class TestCleanUser:
    def test_warm_cache_user_no_flags(self):
        """The false-positive guard: a real user hitting a warm cache."""
        p = _prof(font=15, doc=3, refs={"internal": 15}, uas={"browser": 18},
                  statuses={"200": 15, "304": 3},
                  hours={8: 5, 9: 5, 10: 5, 14: 3},
                  top_paths={"/a.woff2": 4, "/b.css": 4, "/c.js": 4, "/": 3, "/d.jpg": 3})
        v = evaluate(p)
        assert v.flags == ()
        assert v.score == 0
        assert v.reasons == []


class TestStatusDimensions:
    def test_blocked_403(self):
        p = _prof(font=30, refs={"none": 30}, uas={"scraper": 30},
                  statuses={"403": 30}, hours={h: 1 for h in range(24)},
                  top_paths={"/f.woff2": 30})
        v = evaluate(p)
        assert "blocked_403" in v.flags
        assert v.score == 90  # 30+15+15+15+10+5

    def test_probe_404_only(self):
        """A path scanner with a non-browser UA: only D8 fires."""
        p = _prof(other=40, uas={"other": 40}, statuses={"404": 40},
                  top_paths={f"/p{i}": 1 for i in range(40)})
        v = evaluate(p)
        assert v.flags == ("probe_404",)
        assert v.score == 5


class TestGateClasses:
    def test_font_only_gate_misses_css_heavy_hammer(self):
        # css-heavy scraper: with the default gate it is flagged; with
        # gate=("font",) the css volume no longer counts toward D1/D2/D6.
        p = _prof(css=45, refs={"none": 50}, uas={"scraper": 50},
                  statuses={"200": 50}, hours={h: 2 for h in range(24)},
                  top_paths={f"/s{i}.css": 1 for i in range(50)})
        full = evaluate(p, AnalysisConfig())
        assert "no_html_context" in full.flags
        assert full.score >= 40  # 75

        narrow = evaluate(p, AnalysisConfig(gate_classes=("font",)))
        assert set(narrow.flags) == {"no_referer", "bot_ua"}
        assert narrow.score == 30  # below min_score=40 -> not flagged