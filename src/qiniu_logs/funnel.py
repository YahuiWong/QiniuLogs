"""Funnel cross-check over per-IP profiles + verdicts.

Three complementary views (the point is cross-validation, not one number):

1. ``stages`` — a strict sequential funnel: every stage narrows the previous
   one by one evidence layer (static -> volume gate -> html-context ->
   referer -> UA). Shows *where* IPs drop out.
2. ``evidence_matrix`` — per-dimension counts among the F2 (gated) set,
   non-sequential: an IP may be flagged via dimensions the strict funnel
   order doesn't chain (e.g. browser-UA hotlinker failing F5).
3. ``cause_combos`` — which dimension combinations fired among the final
   flagged set: the "problem cause" histogram.
"""

from __future__ import annotations

from collections import Counter

from .dimensions import AnalysisConfig, DIMENSION_IDS, Verdict
from .profile import IPProfile


def _stage_row(sid: str, desc: str, ips: list[str], profiles: dict[str, IPProfile]) -> dict:
    return {
        "id": sid,
        "desc": desc,
        "ips": len(ips),
        "requests": sum(profiles[ip].total for ip in ips),
        "bytes": sum(profiles[ip].bytes_sent for ip in ips),
    }


def build_funnel(
    profiles: dict[str, IPProfile],
    verdicts: dict[str, Verdict],
    cfg: AnalysisConfig | None = None,
) -> dict:
    cfg = cfg or AnalysisConfig()
    gate = {ip: p.gate_total(cfg.gate_classes) for ip, p in profiles.items()}

    def has_flag(ip: str, *dims: str) -> bool:
        v = verdicts.get(ip)
        return v is not None and any(d in v.flags for d in dims)

    f0 = [ip for ip, p in profiles.items() if p.total >= 1]
    f1 = [ip for ip in f0 if gate[ip] >= 1]
    f2 = [ip for ip in f1 if gate[ip] >= cfg.threshold]
    f3 = [ip for ip in f2 if has_flag(ip, "no_html_context")]
    f4 = [ip for ip in f3 if has_flag(ip, "no_referer", "external_referer")]
    f5 = [ip for ip in f4 if has_flag(ip, "bot_ua")]
    flagged = [
        ip for ip in f2
        if verdicts[ip] is not None and verdicts[ip].score >= cfg.min_score
    ]

    stages: list[dict] = []
    prev: int | None = None
    for sid, desc, group in (
        ("F0", "all IPs observed", f0),
        ("F1", "≥1 gate-class request", f1),
        ("F2", f"gate ≥ {cfg.threshold}", f2),
        ("F3", "∩ no HTML/doc context", f3),
        ("F4", "∩ referer evidence (none/external)", f4),
        ("F5", "∩ bot/scraper/empty UA", f5),
    ):
        row = _stage_row(sid, desc, group, profiles)
        row["drop_pct"] = round((1 - row["ips"] / prev) * 100, 1) if prev else None
        stages.append(row)
        prev = row["ips"]

    flagged_row = _stage_row(
        "★", f"flagged: gate ≥ {cfg.threshold} ∧ score ≥ {cfg.min_score}",
        flagged, profiles,
    )

    matrix = {dim: 0 for dim in DIMENSION_IDS}
    for ip in f2:
        v = verdicts.get(ip)
        if v:
            for dim in v.flags:
                matrix[dim] += 1

    combos: Counter = Counter()
    combo_example: dict[tuple, str] = {}
    for ip in flagged:
        v = verdicts[ip]
        key = tuple(sorted(v.flags)) or ("(score only)",)
        combos[key] += 1
        combo_example.setdefault(key, ip)
    cause_combos = [
        {"combo": list(key), "ips": n, "example_ip": combo_example[key]}
        for key, n in combos.most_common(10)
    ]

    return {
        "stages": stages,
        "flagged_row": flagged_row,
        "evidence_matrix": matrix,
        "cause_combos": cause_combos,
        "stage_membership": {
            sid: sorted(group, key=lambda ip: (-gate[ip], ip))[:10]
            for sid, group in (
                ("F0", f0), ("F1", f1), ("F2", f2), ("F3", f3), ("F4", f4), ("F5", f5),
            )
        },
    }