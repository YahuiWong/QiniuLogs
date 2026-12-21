"""Evidence-chain renderer: report row → human-readable proof, per IP.

The chain, bottom to top:

    [6] raw lines      re-streamed from the day's log files, filtered to the IP
    [5] cause combo    which flagged peers share its exact dimension signature
    [4] profile        the distributions the scan aggregated (bars, hours, paths)
    [3] dimensions     per fired dimension: weight + reason + evidence numbers
    [2] funnel path    F0→F5 membership recomputed from the row + config
    [1] verdict        score vs min_score, gate vs threshold

``raw_scan`` recomputes the profile statistics **from raw lines** with the
same classifiers, and ``cross_check`` compares them against the report row —
the chain is only as good as its anchor, so the anchor is verified numerically.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Callable, Iterable, Iterator

from .classify import CANONICAL_STATIC, referer_class, ua_class
from .dimensions import DEFAULT_WEIGHTS, DIMENSION_IDS
from .logparse import parse_line

BAR_WIDTH = 36
_RAW_STORE_CAP = 20_000

#: dimension id -> evidence key (evaluate()'s check order, not weights order)
_DIM_EVIDENCE_KEY = {
    "no_html_context": "d1", "static_dominant": "d2", "no_referer": "d3",
    "external_referer": "d4", "bot_ua": "d5", "single_target": "d6",
    "burst": "d7", "probe_404": "d8", "blocked_403": "d9",
}


def _bar(n: int, total: int, width: int = BAR_WIDTH) -> str:
    if not total or not n:
        return ""
    return "█" * max(1, round(n / total * width))


def _human(n: int) -> str:
    v = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024 or unit == "GB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024


def find_row(data: dict, ip: str, domain: str | None = None) -> tuple[str, dict] | None:
    """(domain, row) for an IP/CIDR — flagged first, then subnets, then top."""
    domains = data.get("domains") or {}
    if domain:
        domains = {domain: domains[domain]} if domain in domains else {}
    for key in ("flagged_ips", "flagged_subnets"):
        for dom, d in domains.items():
            for row in d.get(key, []):
                if row.get("ip") == ip:
                    return dom, row
    for dom, d in domains.items():
        for row in d.get("top_ips", []):
            if row.get("ip") == ip:
                return dom, row
    return None


def digest_rows(data: dict) -> list[dict]:
    """All flagged rows (IPs + subnets) across domains, score-ranked."""
    out: list[dict] = []
    for dom, d in (data.get("domains") or {}).items():
        for row in d.get("flagged_ips", []):
            out.append({**row, "_domain": dom})
        for row in d.get("flagged_subnets", []):
            out.append({**row, "_domain": dom, "_subnet": True})
    out.sort(key=lambda r: (-r.get("score", 0), -r.get("gate_total", 0)))
    return out


def funnel_path(row: dict, cfg: dict) -> tuple[list[tuple[str, str, bool]], bool]:
    """(stages, starred) — membership recomputed from row + config, so it is
    exact even when stage_membership only keeps top-10 members."""
    threshold = cfg.get("threshold", 50)
    min_score = cfg.get("min_score", 40)
    gate = row.get("gate_total", 0)
    score = row.get("score", 0)
    flags = set(row.get("flags", []))
    stages = [
        ("F0", "all IPs observed", row.get("total", 0) >= 1),
        ("F1", "≥1 gate-class request", gate >= 1),
        ("F2", f"gate ≥ {threshold}", gate >= threshold),
        ("F3", "∩ no HTML/doc context", "no_html_context" in flags),
        ("F4", "∩ referer evidence (none/external)",
         bool(flags & {"no_referer", "external_referer"})),
        ("F5", "∩ bot/scraper/empty UA", "bot_ua" in flags),
    ]
    starred = gate >= threshold and score >= min_score
    return stages, starred


def dimension_report(row: dict) -> list[dict]:
    """Per-dimension fired/not-fired with reason + evidence.

    ``evaluate()`` appends flags/reasons in lockstep (check order D1..D9), so
    ``flags.index(dim)`` locates that dimension's reason; the evidence dict
    uses the D-key mapping above.
    """
    flags = list(row.get("flags", []))
    reasons = list(row.get("reasons", []))
    evidence = row.get("evidence", {})
    out: list[dict] = []
    for dim in DIMENSION_IDS:
        fired = dim in flags
        pos = flags.index(dim) if fired else None
        out.append({
            "id": dim,
            "weight": DEFAULT_WEIGHTS[dim],
            "fired": fired,
            "reason": reasons[pos] if fired and pos is not None and pos < len(reasons) else "",
            "evidence": evidence.get(_DIM_EVIDENCE_KEY[dim]) if fired else None,
        })
    return out


def profile_lines(row: dict) -> list[str]:
    """Section [4]: distributions with bars."""
    total = max(row.get("total", 0), 1)
    lines: list[str] = []
    lines.append(
        f"  requests={row.get('total', 0)}  gate={row.get('gate_total', 0)}  "
        f"bytes={_human(row.get('bytes_sent', 0))}  "
        f"avg_resp={row.get('avg_resp_time_ms')} ms"
    )
    lines.append("  classes  (▸ = gate-class):")
    for cls, n in sorted(row.get("classes", {}).items(), key=lambda kv: -kv[1]):
        mark = "▸" if cls in CANONICAL_STATIC else " "
        lines.append(f"    {mark} {cls:<6} {n:>8}  {_bar(n, total)}")
    lines.append("  statuses:")
    for st, n in sorted(row.get("statuses", {}).items()):
        lines.append(f"      {st:<6} {n:>8}  {_bar(n, total)}")
    refs = row.get("referers", {})
    refs_total = sum(refs.values())
    lines.append(f"  referers (static-class scoped, n={refs_total}):")
    for rc, n in sorted(refs.items(), key=lambda kv: -kv[1]):
        lines.append(f"      {rc:<9} {n:>8}  {_bar(n, max(refs_total, 1))}")
    lines.append("  user-agents:")
    for uc, n in sorted(row.get("uas", {}).items(), key=lambda kv: -kv[1]):
        lines.append(f"      {uc:<9} {n:>8}  {_bar(n, total)}")
    hours = row.get("hours", {})
    if hours:
        lines.append("  hour histogram (log tz):")
        for h in sorted(hours, key=int):
            n = hours[h]
            lines.append(f"      {int(h):02d}:00  {n:>8}  {_bar(n, total)}")
    if row.get("top_paths"):
        lines.append("  top paths:")
        for p, c in row["top_paths"][:8]:
            lines.append(f"      {c:>8}  {p}")
    lines.append(f"  first_seen={row.get('first_seen')}  last_seen={row.get('last_seen')}")
    lines.append(
        f"  first_static={row.get('first_static_seen')}  first_doc={row.get('first_doc_seen')}"
    )
    return lines


def peer_ips(data: dict, row: dict) -> list[str]:
    """Flagged rows sharing the exact sorted dimension signature."""
    sig = tuple(sorted(row.get("flags", [])))
    if not sig:
        return []
    out: list[str] = []
    for d in (data.get("domains") or {}).values():
        for r in d.get("flagged_ips", []):
            if r is not row and tuple(sorted(r.get("flags", []))) == sig:
                out.append(r["ip"])
    return out


def raw_scan(
    files: Iterable[dict],
    stream: Callable[[str], Iterator[str]],
    ip: str,
    domains: frozenset[str],
) -> dict:
    """Re-stream the day's files; recompute profile stats from raw lines.

    Filter: bare IP → line-prefix match; CIDR → parsed address in network.
    Line storage caps at ``_RAW_STORE_CAP`` (counting continues past the cap).
    """
    network = ipaddress.ip_network(ip, strict=False) if "/" in ip else None
    target = ip + " "
    stored: list[str] = []
    capped = False
    count = 0
    bytes_sent = 0
    classes: Counter = Counter()
    statuses: Counter = Counter()
    referers: Counter = Counter()
    uas: Counter = Counter()
    hours: Counter = Counter()
    first_ts = last_ts = None

    for fi in files:
        for line in stream(fi["url"]):
            line = line.strip()
            if not line:
                continue
            if network is None:
                if not line.startswith(target):
                    continue
            else:
                head = line.split(" ", 1)[0]
                try:
                    addr = ipaddress.ip_address(head)
                except ValueError:
                    continue
                if addr.version != network.version or addr not in network:
                    continue
            entry = parse_line(line)
            if entry is None:
                continue
            count += 1
            bytes_sent += entry.size
            cls = entry.path_class
            classes[cls] += 1
            statuses[str(entry.status)] += 1
            if cls in CANONICAL_STATIC:
                referers[referer_class(entry.referer, domains)] += 1
            uas[ua_class(entry.user_agent)] += 1
            ts = entry.ts
            if ts:
                hours[ts.hour] += 1
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
            if not capped:
                if len(stored) < _RAW_STORE_CAP:
                    stored.append(line)
                else:
                    capped = True

    samples: list[str] = []
    if stored:
        n = len(stored)
        picks = sorted({0, 1, 2, n // 2, n - 3, n - 2, n - 1})
        seen: set[str] = set()
        samples = [
            s for i in picks if 0 <= i < n
            for s in [stored[i]] if not (s in seen or seen.add(s))
        ]
    return {
        "count": count, "bytes_sent": bytes_sent, "classes": classes,
        "statuses": statuses, "referers": referers, "uas": uas, "hours": hours,
        "first_ts": first_ts, "last_ts": last_ts,
        "samples": samples, "stored": len(stored), "capped": capped,
    }


def cross_check(raw: dict, row: dict) -> list[tuple[str, bool, str]]:
    """(field, ok, detail) — raw-line-derived stats vs the report row."""
    out: list[tuple[str, bool, str]] = []

    def cmp(name: str, a: int, b: int):
        out.append((name, a == b, f"raw={a} report={b}"))

    cmp("requests", raw["count"], row.get("total", 0))
    cmp("bytes_sent", raw["bytes_sent"], row.get("bytes_sent", 0))
    for cls in sorted(set(raw["classes"]) | set(row.get("classes", {}))):
        cmp(f"class:{cls}", raw["classes"].get(cls, 0), row.get("classes", {}).get(cls, 0))
    for st in sorted(set(raw["statuses"]) | set(row.get("statuses", {}))):
        cmp(f"status:{st}", raw["statuses"].get(st, 0), row.get("statuses", {}).get(st, 0))
    for rc in sorted(set(raw["referers"]) | set(row.get("referers", {}))):
        cmp(f"referer:{rc}", raw["referers"].get(rc, 0), row.get("referers", {}).get(rc, 0))
    for uc in sorted(set(raw["uas"]) | set(row.get("uas", {}))):
        cmp(f"ua:{uc}", raw["uas"].get(uc, 0), row.get("uas", {}).get(uc, 0))
    rh = {int(h): c for h, c in row.get("hours", {}).items()}
    for h in sorted(set(raw["hours"]) | set(rh)):
        cmp(f"hour:{h:02d}", raw["hours"].get(h, 0), rh.get(h, 0))
    fs = raw["first_ts"].isoformat() if raw["first_ts"] else None
    out.append(("first_seen", fs == row.get("first_seen"),
                f"raw={fs} report={row.get('first_seen')}"))
    ls = raw["last_ts"].isoformat() if raw["last_ts"] else None
    out.append(("last_seen", ls == row.get("last_seen"),
                f"raw={ls} report={row.get('last_seen')}"))
    return out


def render_chain(
    data: dict, domain: str, row: dict, cfg: dict, raw: dict | None = None,
) -> str:
    """Full evidence chain for one row (sections [1]-[6]; [6] needs ``raw``)."""
    ip = row["ip"]
    lines: list[str] = []
    add = lines.append
    add(f"═══ evidence chain: {ip} @ {domain} ═══")

    # [1] verdict
    threshold = cfg.get("threshold", 50)
    min_score = cfg.get("min_score", 40)
    dims = dimension_report(row)
    fired = [d for d in dims if d["fired"]]
    add(
        f"[1] verdict   score {row.get('score', 0)}/100 (cutoff {min_score}) · "
        f"gate {row.get('gate_total', 0)} (threshold {threshold}) · "
        f"{len(fired)}/9 dimensions fired"
    )

    # [2] funnel
    stages, starred = funnel_path(row, cfg)
    path = " → ".join(f"{sid}{'✓' if ok else '✗'}" for sid, _, ok in stages)
    drop = next((f"{sid} {desc}" for sid, desc, ok in stages if not ok),
                "— (survived all)")
    add(f"[2] funnel    {path} → {'★ flagged' if starred else 'no ★'}")
    add(f"              drop point: {drop}")

    # [3] dimensions
    add("[3] dimensions")
    for d in dims:
        if d["fired"]:
            add(f"    {d['id']:<18} +{d['weight']:<3} {d['reason']}")
            if d["evidence"]:
                add(f"    {'':<18}   evidence: {d['evidence']}")
        else:
            add(f"    {d['id']:<18}  —   not fired")

    # [4] profile
    add("[4] profile")
    lines.extend(profile_lines(row))

    # [5] combo
    peers = peer_ips(data, row)
    sig = "+".join(sorted(row.get("flags", []))) or "(score only)"
    add(f"[5] combo     {sig}")
    add(f"              peers: {', '.join(peers) if peers else '—'}")

    # [6] raw proof
    if raw is not None:
        add("[6] raw proof")
        add(f"    re-streamed the day's files, matched {raw['count']} lines"
            + (" (line storage capped)" if raw["capped"] else ""))
        checks = cross_check(raw, row)
        bad = [c for c in checks if not c[1]]
        if not bad:
            add(f"    cross-check: ✓ all {len(checks)} fields match the report row")
        else:
            add(f"    cross-check: {len(bad)}/{len(checks)} MISMATCH:")
            for name, ok, detail in bad[:12]:
                add(f"      ✗ {name}: {detail}")
        add(f"    sample lines (first/mid/last of {raw['stored']} stored):")
        for s in raw["samples"]:
            add(f"      | {s}")
    return "\n".join(lines)