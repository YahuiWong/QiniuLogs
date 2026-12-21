"""IPProfile: streaming aggregation, bounded memory, subnet merge."""

import json
from collections import Counter
from datetime import datetime, timedelta, timezone

from qiniu_logs.logparse import parse_line
from qiniu_logs.profile import IPProfile, aggregate_subnet, subnet_of

TZ = timezone(timedelta(hours=8))


def _entry(ip="1.2.3.4", url="https://d.example.com/a.woff2", *, status=200, size=100,
           ts="13/Feb/2026:12:00:00 +0800", ref="-", ua="curl/8.0", hit="MISS"):
    return parse_line(
        f'{ip} {hit} 3 [{ts}] "GET {url} HTTP/1.1" {status} {size} "{ref}" "{ua}"'
    )


def test_record_populates_all_counters():
    p = IPProfile(ip="1.2.3.4")
    e = _entry(url="https://d.example.com/fonts/a.woff2", size=500,
               ts="13/Feb/2026:09:15:00 +0800", ref="https://d.example.com/",
               ua="Mozilla/5.0")
    p.record(e, "internal", "browser", e.ts)
    assert p.total == 1
    assert p.bytes_sent == 500
    assert p.classes == Counter({"font": 1})
    assert p.statuses == Counter({"200": 1})
    assert p.referers == Counter({"internal": 1})
    assert p.uas == Counter({"browser": 1})
    assert p.hit_miss == Counter({"MISS": 1})
    assert p.hours == Counter({9: 1})
    assert p.first_ts == datetime(2026, 2, 13, 9, 15, tzinfo=TZ)
    assert p.last_ts == p.first_ts
    assert p.first_class_ts["font"] == p.first_ts
    assert p.top_paths["/fonts/a.woff2"] == 1
    assert p.resp_time_sum == 3 and p.resp_time_n == 1
    assert p.avg_resp_time_ms == 3.0


def test_doc_request_referer_not_counted():
    """Referer stats are scoped to static-class requests — a doc request's
    referer says nothing about asset hotlinking."""
    p = IPProfile(ip="1.2.3.4")
    e = _entry(url="https://d.example.com/", ref="https://evil.com")
    p.record(e, "external", "browser", e.ts)
    assert p.classes["doc"] == 1
    assert p.referers.total() == 0  # doc-class referer excluded
    assert p.uas["browser"] == 1    # but UA is counted for all requests


def test_gate_and_static_refs():
    p = IPProfile(ip="1.2.3.4")
    for i in range(3):
        p.record(_entry(url=f"https://d.example.com/f{i}.woff2"), "none", "scraper", None)
    p.record(_entry(url="https://d.example.com/about.html"), "external", "browser", None)
    assert p.gate_total(("font", "css", "js", "img")) == 3
    assert p.static_refs_total() == 3
    assert p.first_static_ts(("font",)) is None  # ts-less records


def test_top_paths_pruned_to_bounded_counter():
    p = IPProfile(ip="1.2.3.4")
    for i in range(60):
        p.record(_entry(url=f"https://d.example.com/p{i}.woff2"), "none", "scraper", None)
    assert len(p.top_paths) <= 40
    for _ in range(50):
        p.record(_entry(url="https://d.example.com/hot.woff2"), "none", "scraper", None)
    assert p.top_paths["/hot.woff2"] == 50  # the hot path survives pruning
    assert len(p.top_paths) <= 40


def test_merge_and_subnet_aggregation():
    a = IPProfile(ip="1.2.3.4")
    b = IPProfile(ip="1.2.3.9")
    ea = _entry(ip="1.2.3.4", url="https://d.example.com/a.woff2",
                ts="13/Feb/2026:10:00:00 +0800", size=100)
    eb = _entry(ip="1.2.3.9", url="https://d.example.com/b.woff2",
                ts="13/Feb/2026:11:00:00 +0800", size=200)
    a.record(ea, "none", "scraper", ea.ts)
    b.record(eb, "none", "scraper", eb.ts)

    merged = aggregate_subnet({"1.2.3.4": a, "1.2.3.9": b}, 24)
    assert set(merged) == {"1.2.3.0/24"}
    m = merged["1.2.3.0/24"]
    assert m.ip == "1.2.3.0/24"  # bucket relabeled, not the first member IP
    assert m.total == 2
    assert m.bytes_sent == 300
    assert m.first_ts == datetime(2026, 2, 13, 10, 0, tzinfo=TZ)
    assert m.last_ts == datetime(2026, 2, 13, 11, 0, tzinfo=TZ)
    assert m.classes["font"] == 2
    assert m.gate_total(("font",)) == 2


def test_subnet_of():
    assert subnet_of("1.2.3.9", 24) == "1.2.3.0/24"
    assert subnet_of("1.2.3.9", 16) == "1.2.0.0/16"
    assert subnet_of("1.2.3.9", 32) == "1.2.3.9/32"
    assert subnet_of("2001:db8::1", 64) == "2001:db8::/64"
    # prefix overflow returns None instead of exploding (live crash: v4 addr + /64)
    assert subnet_of("183.131.178.61", 64) is None
    assert subnet_of("2001:db8::1", 129) is None
    assert subnet_of("bogus", 24) is None


def test_subnet_aggregation_ipv6():
    """The live farm was 16 IPv6 addresses in one /64 — aggregation must fold those."""
    ips = [f"240e:946:6002:200::{x}" for x in ("5f", "8b", "b")]
    profiles = {}
    for ip in ips:
        p = IPProfile(ip=ip)
        e = _entry(ip=ip, url="https://d.example.com/f.svg")
        p.record(e, "none", "browser", e.ts)
        profiles[ip] = p
    out = aggregate_subnet(profiles, 64)
    assert set(out) == {"240e:946:6002:200::/64"}
    m = out["240e:946:6002:200::/64"]
    assert m.ip == "240e:946:6002:200::/64"
    assert m.total == 3


def test_to_dict_is_json_safe():
    p = IPProfile(ip="1.2.3.4")
    e = _entry()
    p.record(e, "none", "scraper", e.ts)
    d = p.to_dict(("font", "css"))
    json.dumps(d)  # no Counter/datetime leakage
    assert d["gate_total"] == 1
    assert d["hours"] == {"12": 1}
    assert d["top_paths"] == [["/a.woff2", 1]]
    assert d["first_seen"] == "2026-02-13T12:00:00+08:00"
    assert d["first_doc_seen"] is None