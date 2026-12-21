"""Per-IP profile: the lean, memory-bounded aggregation record.

One streaming pass fills these; every later stage (dimensions, funnel,
subnet aggregation, report) works off them — log files are never re-read.

Memory budget per profile ≈ 1 KB (bounded counters + capped top-paths),
so ~1M distinct IPs ≈ 1 GB worst case. For bigger days, swap the collector
to a columnar backend (SQLite/DuckDB/Polars) behind the same interface.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from .classify import CANONICAL_STATIC
from .logparse import LogEntry

#: top-paths Counter prunes to this many entries whenever it exceeds 2x.
_PATHS_SOFT_CAP = 40
_PATHS_KEEP = 20


@dataclass
class IPProfile:
    ip: str
    total: int = 0
    bytes_sent: int = 0
    classes: Counter = field(default_factory=Counter)      # font/css/js/img/doc/other
    statuses: Counter = field(default_factory=Counter)     # "200"/"403"/...
    referers: Counter = field(default_factory=Counter)     # none/internal/external — static-class requests only
    uas: Counter = field(default_factory=Counter)          # empty/bot/scraper/browser/other — all requests
    hit_miss: Counter = field(default_factory=Counter)     # HIT/MISS/UNKNOWN
    hours: Counter = field(default_factory=Counter)        # hour-of-day (log tz) -> requests
    first_class_ts: dict[str, datetime] = field(default_factory=dict)  # per ext-class first seen
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    top_paths: Counter = field(default_factory=Counter)   # capped ~20 entries
    resp_time_sum: int = 0
    resp_time_n: int = 0

    # -- aggregation ---------------------------------------------------------

    def record(self, entry: LogEntry, ref_cls: str, ua_cls: str,
               ts: datetime | None) -> None:
        self.total += 1
        self.bytes_sent += entry.size
        cls = entry.path_class
        self.classes[cls] += 1
        self.statuses[str(entry.status)] += 1
        if entry.hit_miss:
            self.hit_miss[entry.hit_miss] += 1
        if cls in CANONICAL_STATIC:
            self.referers[ref_cls] += 1
        self.uas[ua_cls] += 1
        if ts:
            self.hours[ts.hour] += 1
            if self.first_ts is None or ts < self.first_ts:
                self.first_ts = ts
            if self.last_ts is None or ts > self.last_ts:
                self.last_ts = ts
            prev = self.first_class_ts.get(cls)
            if prev is None or ts < prev:
                self.first_class_ts[cls] = ts
        if entry.response_time_ms is not None:
            self.resp_time_sum += entry.response_time_ms
            self.resp_time_n += 1
        path = entry.path or "/"
        self.top_paths[path] += 1
        if len(self.top_paths) > _PATHS_SOFT_CAP:
            self.top_paths = Counter(dict(self.top_paths.most_common(_PATHS_KEEP)))

    def merge(self, other: IPProfile) -> None:
        """Fold ``other`` into this profile (used by /24 subnet aggregation)."""
        self.total += other.total
        self.bytes_sent += other.bytes_sent
        self.classes.update(other.classes)
        self.statuses.update(other.statuses)
        self.referers.update(other.referers)
        self.uas.update(other.uas)
        self.hit_miss.update(other.hit_miss)
        self.hours.update(other.hours)
        for cls, ts in other.first_class_ts.items():
            prev = self.first_class_ts.get(cls)
            if prev is None or ts < prev:
                self.first_class_ts[cls] = ts
        if other.first_ts and (self.first_ts is None or other.first_ts < self.first_ts):
            self.first_ts = other.first_ts
        if other.last_ts and (self.last_ts is None or other.last_ts > self.last_ts):
            self.last_ts = other.last_ts
        self.top_paths.update(other.top_paths)
        if len(self.top_paths) > _PATHS_SOFT_CAP:
            self.top_paths = Counter(dict(self.top_paths.most_common(_PATHS_KEEP)))
        self.resp_time_sum += other.resp_time_sum
        self.resp_time_n += other.resp_time_n

    # -- derived values -------------------------------------------------------

    def gate_total(self, gate_classes) -> int:
        return sum(self.classes[c] for c in gate_classes)

    def static_refs_total(self) -> int:
        return sum(self.referers.values())

    def first_static_ts(self, gate_classes) -> datetime | None:
        tss = [self.first_class_ts[c] for c in gate_classes if c in self.first_class_ts]
        return min(tss) if tss else None

    @property
    def avg_resp_time_ms(self) -> float | None:
        return self.resp_time_sum / self.resp_time_n if self.resp_time_n else None

    def to_dict(self, gate_classes) -> dict:
        gate = self.gate_total(gate_classes)
        first_static = self.first_static_ts(gate_classes)
        return {
            "ip": self.ip,
            "total": self.total,
            "gate_total": gate,
            "bytes_sent": self.bytes_sent,
            "classes": dict(self.classes),
            "statuses": dict(self.statuses.most_common()),
            "referers": dict(self.referers),
            "uas": dict(self.uas.most_common()),
            "hit_miss": dict(self.hit_miss),
            "hours": {str(h): c for h, c in sorted(self.hours.items())},
            "first_seen": self.first_ts.isoformat() if self.first_ts else None,
            "last_seen": self.last_ts.isoformat() if self.last_ts else None,
            "first_static_seen": first_static.isoformat() if first_static else None,
            "first_doc_seen": (
                self.first_class_ts["doc"].isoformat()
                if "doc" in self.first_class_ts else None
            ),
            "top_paths": [[p, c] for p, c in self.top_paths.most_common(_PATHS_KEEP)],
            "avg_resp_time_ms": (
                round(self.avg_resp_time_ms, 1)
                if self.avg_resp_time_ms is not None else None
            ),
        }


def aggregate_subnet(profiles: dict[str, IPProfile], prefix: int = 24) -> dict[str, IPProfile]:
    """Fold profiles into /prefix CIDR buckets (both address families;
    unparseable IPs and prefix overflow pass through un-folded).

    Bucket profiles are relabeled ``ip = CIDR`` (the first member's object is
    reused; callers must not need the original per-IP dict afterwards —
    ``scan_day`` builds ``flagged_ips`` before aggregating).
    """
    out: dict[str, IPProfile] = {}
    for ip, p in profiles.items():
        key = subnet_of(ip, prefix) or ip
        if key in out:
            out[key].merge(p)
        else:
            p.ip = key
            out[key] = p
    return out


def subnet_of(ip: str, prefix: int) -> str | None:
    """IP -> CIDR string: '1.2.3.9'/24 -> '1.2.3.0/24', '240e::5f'/64 -> '240e::/64'.

    None when unparseable or when the prefix overflows the address family
    (IPv4 needs <=32, IPv6 <=128) — e.g. a v4 address given prefix 64.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not 0 <= prefix <= (32 if addr.version == 4 else 128):
        return None
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))