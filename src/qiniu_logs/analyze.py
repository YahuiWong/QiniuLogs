"""Scan orchestration: list files → stream-parse → profiles → verdicts → funnel → report.

Pipeline (one pass per log file; memory bounded by distinct-IP count):

    fusion.list_logs(day, domains)
      → per file: fusion.stream_lines(url)        # incremental gzip, never buffered whole
      → parse_line → classify (referer/ua) → IPProfile.record
      → evaluate(profile) per IP                   # 9 dimensions + weighted score
      → build_funnel(...)                          # cross-check views
      → report dict (JSON-serializable)            # the scan ↔ push contract

``push`` never touches the logs again — it reads this report.
"""

from __future__ import annotations

from typing import Callable

from .classify import referer_class, ua_class
from .client import FusionClient
from .dimensions import AnalysisConfig, evaluate
from .funnel import build_funnel
from .logparse import parse_line
from .profile import IPProfile, aggregate_subnet


def scan_day(
    fusion: FusionClient,
    day: str,
    domains: list[str],
    cfg: AnalysisConfig | None = None,
    progress: Callable[[str], None] = print,
    subnet: int | None = None,
) -> dict:
    """Analyze one day of logs across ``domains``; return the report dict."""
    cfg = cfg or AnalysisConfig()
    domain_set = frozenset(d.lower() for d in domains)
    listing = fusion.list_logs(day, domains)

    domains_out: dict[str, dict] = {}
    totals = {"ips": 0, "requests": 0, "gate_requests": 0, "bytes": 0, "flagged": 0}

    for domain in domains:
        files = sorted(listing.get(domain) or [], key=lambda f: f.get("name", ""))
        profiles: dict[str, IPProfile] = {}
        line_count = parsed = parse_failures = 0
        requests = bytes_sent = gate_requests = file_failures = 0

        for fi in files:
            progress(f"  [{domain}] {fi.get('name')} ({fi.get('size', '?')} B)")
            try:
                for line in fusion.stream_lines(fi["url"]):
                    line = line.strip()
                    if not line:
                        continue
                    line_count += 1
                    entry = parse_line(line)
                    if entry is None:
                        parse_failures += 1
                        continue
                    parsed += 1
                    requests += 1
                    bytes_sent += entry.size
                    if entry.path_class in cfg.gate_classes:
                        gate_requests += 1
                    p = profiles.get(entry.ip)
                    if p is None:
                        p = profiles[entry.ip] = IPProfile(ip=entry.ip)
                    p.record(
                        entry,
                        referer_class(entry.referer, domain_set),
                        ua_class(entry.user_agent),
                        entry.ts,
                    )
            except Exception as exc:  # noqa: BLE001 — one bad file must not kill the scan
                file_failures += 1
                progress(f"    ! file failed: {exc}")

        verdicts = {ip: evaluate(p, cfg) for ip, p in profiles.items()}
        funnel = build_funnel(profiles, verdicts, cfg)

        def rank(i: str) -> tuple:
            return (-verdicts[i].score, -profiles[i].gate_total(cfg.gate_classes), i)

        flagged_ips = [
            verdicts[i].to_row(profiles[i], cfg.gate_classes)
            for i in sorted(
                (i for i in profiles
                 if profiles[i].gate_total(cfg.gate_classes) >= cfg.threshold
                 and verdicts[i].score >= cfg.min_score),
                key=rank,
            )
        ]
        top_ips = [
            verdicts[i].to_row(profiles[i], cfg.gate_classes)
            for i in sorted(
                profiles,
                key=lambda i: (-profiles[i].gate_total(cfg.gate_classes),
                               -verdicts[i].score, i),
            )[:50]
        ]

        entry_out: dict = {
            "file_count": len(files),
            "file_failures": file_failures,
            "line_count": line_count,
            "parsed_lines": parsed,
            "parse_failures": parse_failures,
            "requests": requests,
            "gate_requests": gate_requests,
            "bytes_sent": bytes_sent,
            "ip_count": len(profiles),
            "funnel": funnel,
            "flagged_ips": flagged_ips,
            "top_ips": top_ips,
        }

        if subnet:
            sub_profiles = aggregate_subnet(profiles, subnet)
            sub_verdicts = {ip: evaluate(p, cfg) for ip, p in sub_profiles.items()}
            entry_out["flagged_subnets"] = [
                sub_verdicts[i].to_row(sub_profiles[i], cfg.gate_classes)
                for i in sorted(
                    (i for i in sub_profiles
                     if sub_profiles[i].gate_total(cfg.gate_classes) >= cfg.threshold
                     and sub_verdicts[i].score >= cfg.min_score),
                    key=lambda i: (-sub_verdicts[i].score,
                                   -sub_profiles[i].gate_total(cfg.gate_classes), i),
                )
            ]

        domains_out[domain] = entry_out
        totals["ips"] += len(profiles)
        totals["requests"] += requests
        totals["gate_requests"] += gate_requests
        totals["bytes"] += bytes_sent
        totals["flagged"] += len(flagged_ips)

    return {"day": day, "totals": totals, "domains": domains_out}