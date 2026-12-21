"""Qiniu CDN access-log line parser.

Documented format — 11 space-separated fields, request/referer/UA quoted::

    ClientIP HitMiss ResponseTime [Time] "Method URL Protocol" StatusCode TrafficSize "Referer" "UserAgent"

Doc example::

    148.153.188.135 UNKNOWN 1 [13/Feb/2026:12:09:15 +0800] "GET https://test.example.com/qiniu_do_not_delete.gif HTTP/1.1" 403 345 "-" "Q-uc-client"

Notes:
- The URL is **absolute** (includes the domain), so the path for extension
  matching comes from ``urlparse(...).path`` (query string already stripped).
- Blacklisted IPs keep appearing in logs with status 403 — useful signal.
- ``path_class`` / ``ts`` are cached lazy properties (slots dataclass +
  ``object.__setattr__``) — the scan loop is the hottest path in the tool.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urlparse

LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+'
    r'(?P<hit>\S+)\s+'
    r'(?P<rt>\S+)\s+'
    r'\[(?P<time>[^\]]*)\]\s+'
    r'"(?P<request>.*?)"\s+'
    r'(?P<status>\d{3})\s+'
    r'(?P<size>\d+)\s+'
    r'"(?P<referer>[^"]*)"\s+'
    r'"(?P<ua>.*)"\s*$'
)


@dataclass(frozen=True, slots=True)
class LogEntry:
    ip: str
    hit_miss: str
    response_time_ms: int | None
    time_local: str
    method: str
    url: str
    protocol: str
    status: int
    size: int
    referer: str
    user_agent: str
    # cached lazy-compute slots (private; excluded from repr/eq)
    _ts: datetime | None = field(default=None, repr=False, compare=False)
    _path_class: str | None = field(default=None, repr=False, compare=False)
    _ts_parsed: bool = field(default=False, repr=False, compare=False)

    @property
    def path(self) -> str:
        """URL path with query stripped — for extension matching."""
        return urlparse(self.url).path

    @property
    def path_class(self) -> str:
        """font/css/js/img/doc/other for this entry's path (lazy, cached)."""
        if self._path_class is None:
            from .classify import ext_class  # local import: breaks the module cycle
            object.__setattr__(self, "_path_class", ext_class(self.path))
        return self._path_class

    @property
    def ts(self) -> datetime | None:
        """Parsed ``time_local`` (``%d/%b/%Y:%H:%M:%S %z``), cached."""
        if not self._ts_parsed:
            object.__setattr__(self, "_ts_parsed", True)
            object.__setattr__(self, "_ts", parse_log_time(self.time_local))
        return self._ts


def parse_log_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def parse_line(line: str) -> LogEntry | None:
    """Parse one log line; strict regex first, lenient salvage second."""
    m = LINE_RE.match(line)
    if m:
        req = m.group("request").split()
        if len(req) >= 2:
            try:
                rt = int(m.group("rt"))
            except ValueError:
                rt = None
            return LogEntry(
                ip=m.group("ip"),
                hit_miss=m.group("hit"),
                response_time_ms=rt,
                time_local=m.group("time"),
                method=req[0],
                url=req[1],
                protocol=req[2] if len(req) > 2 else "",
                status=int(m.group("status")),
                size=int(m.group("size")),
                referer=m.group("referer"),
                user_agent=m.group("ua"),
            )
    return _parse_lenient(line)


def _parse_lenient(line: str) -> LogEntry | None:
    """Salvage lines the strict regex rejects (missing UA, odd quoting).

    Recovers ip + request group + status/size best-effort; referer/UA empty.
    """
    parts = line.split()
    if len(parts) < 5:
        return None
    quoted = re.search(r'"([^"]*)"', line)  # first quoted group = request
    if not quoted:
        return None
    toks = quoted.group(1).split()
    if len(toks) < 2:
        return None
    status = size = 0
    after = line[quoted.end():]
    m2 = re.match(r"\s+(\d{3})\s+(\d+)", after)
    if m2:
        status, size = int(m2.group(1)), int(m2.group(2))
    try:
        rt = int(parts[2])
    except (ValueError, IndexError):
        rt = None
    time_local = ""
    if len(parts) > 4 and parts[3].startswith("["):
        time_local = parts[3].lstrip("[") + " " + parts[4]
    return LogEntry(
        ip=parts[0],
        hit_miss=parts[1] if len(parts) > 1 else "",
        response_time_ms=rt,
        time_local=time_local,
        method=toks[0],
        url=toks[1],
        protocol=toks[2] if len(toks) > 2 else "",
        status=status,
        size=size,
        referer="",
        user_agent="",
    )