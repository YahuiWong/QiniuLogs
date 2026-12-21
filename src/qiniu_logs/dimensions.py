"""Dimension engine: per-IP evidence flags + weighted risk score.

Each dimension answers one behavioral question about an IP. The score is the
sum of fired-dimension weights (capped at 100); an IP is a blacklist candidate
when it passes the volume gate (``gate_total >= threshold``) AND
``score >= min_score``. No single dimension flags alone — that is what keeps
warm-cache real users out (see README).

Dimensions (id, weight, question):
  no_html_context  (30)  static assets requested with no HTML/doc request at
                         all, or the first static request PRECEDES the first
                         doc request (browsers fetch the page first)
  external_referer (20)  static requests carrying a foreign-site referer
                         (hotlinking)
  static_dominant  (15)  gate-class ratio >= 98% — never browses a page
  no_referer       (15)  static requests with no referer (direct/scripted)
  bot_ua           (15)  bot / scraper / empty user-agent dominant
  single_target    (10)  one path >= 80% of all requests (asset hammering)
  burst            (10)  one hour >= 80% of requests (machine burst, not
                         diurnal)
  probe_404         (5)  404-dominant (path probing / scanning)
  blocked_403       (5)  403-dominant (already blacklisted — still hitting
                         the edge; informational)
"""

from __future__ import annotations

from dataclasses import dataclass

from .classify import DEFAULT_GATE_CLASSES
from .profile import IPProfile


@dataclass
class AnalysisConfig:
    """Tunables for the volume gate and every dimension."""

    threshold: int = 50          # F2 gate: gate-class requests per day
    min_score: int = 40          # flagged cutoff
    gate_classes: tuple[str, ...] = DEFAULT_GATE_CLASSES
    # D1 no_html_context
    d1_min_static: int = 10
    # D2 static_dominant
    d2_min_total: int = 20
    d2_ratio: float = 0.98
    # D3 no_referer (scoped to static-class requests)
    d3_min_static: int = 10
    d3_ratio: float = 0.8
    # D4 external_referer
    d4_min_static: int = 10
    d4_ratio: float = 0.5
    # D5 bot_ua
    d5_min_total: int = 10
    d5_ratio: float = 0.8
    # D6 single_target
    d6_min_gate: int = 20
    d6_share: float = 0.8
    # D7 burst
    d7_min_total: int = 30
    d7_share: float = 0.8
    # D8 probe_404
    d8_min_total: int = 20
    d8_ratio: float = 0.5
    # D9 blocked_403
    d9_min_total: int = 10
    d9_ratio: float = 0.5


DEFAULT_WEIGHTS: dict[str, int] = {
    "no_html_context": 30,
    "external_referer": 20,
    "static_dominant": 15,
    "no_referer": 15,
    "bot_ua": 15,
    "single_target": 10,
    "burst": 10,
    "probe_404": 5,
    "blocked_403": 5,
}

#: dimension ids in declaration order (funnel matrix / report keys)
DIMENSION_IDS = tuple(DEFAULT_WEIGHTS)


@dataclass
class Verdict:
    ip: str
    score: int
    flags: tuple[str, ...]
    reasons: list[str]
    evidence: dict

    def to_row(self, profile: IPProfile, gate_classes) -> dict:
        row = profile.to_dict(gate_classes)
        row.update({
            "score": self.score,
            "flags": list(self.flags),
            "reasons": self.reasons,
            "evidence": self.evidence,
        })
        return row


def _fmt_ts(ts) -> str:
    return ts.strftime("%H:%M:%S") if ts else "—"


def evaluate(profile: IPProfile, cfg: AnalysisConfig | None = None) -> Verdict:
    cfg = cfg or AnalysisConfig()
    gate_classes = cfg.gate_classes
    total = profile.total
    gate = profile.gate_total(gate_classes)
    doc = profile.classes.get("doc", 0)
    refs_total = profile.static_refs_total()
    flags: list[str] = []
    reasons: list[str] = []
    evidence: dict = {"total": total, "gate": gate, "doc": doc, "static_refs": refs_total}

    first_static = profile.first_static_ts(gate_classes)
    first_doc = profile.first_class_ts.get("doc")

    # D1 no_html_context — the html-first check
    if gate >= cfg.d1_min_static:
        if doc == 0:
            flags.append("no_html_context")
            reasons.append(f"{gate} gate-class requests with 0 doc requests (no HTML context)")
            evidence["d1"] = {"static": gate, "doc": 0, "mode": "no_doc"}
        elif first_static and first_doc and first_static < first_doc:
            flags.append("no_html_context")
            reasons.append(
                f"first static {_fmt_ts(first_static)} precedes first doc {_fmt_ts(first_doc)}"
            )
            evidence["d1"] = {
                "static": gate, "doc": doc, "mode": "static_first",
                "first_static": first_static.isoformat(),
                "first_doc": first_doc.isoformat(),
            }

    # D2 static_dominant
    if total >= cfg.d2_min_total and gate / total >= cfg.d2_ratio:
        flags.append("static_dominant")
        reasons.append(f"gate-class {gate}/{total} = {gate / total:.0%} of all requests")
        evidence["d2"] = {"ratio": round(gate / total, 3)}

    # D3 no_referer
    if refs_total >= cfg.d3_min_static:
        none_n = profile.referers.get("none", 0)
        if none_n / refs_total >= cfg.d3_ratio:
            flags.append("no_referer")
            reasons.append(f"static referers: none {none_n}/{refs_total} = {none_n / refs_total:.0%}")
            evidence["d3"] = {"none": none_n, "static_refs": refs_total}

    # D4 external_referer (hotlinking)
    if refs_total >= cfg.d4_min_static:
        ext_n = profile.referers.get("external", 0)
        if ext_n / refs_total >= cfg.d4_ratio:
            flags.append("external_referer")
            reasons.append(f"static referers: external {ext_n}/{refs_total} = {ext_n / refs_total:.0%} (hotlink)")
            evidence["d4"] = {"external": ext_n, "static_refs": refs_total}

    # D5 bot_ua
    if total >= cfg.d5_min_total:
        prog = sum(profile.uas.get(k, 0) for k in ("bot", "scraper", "empty"))
        if prog / total >= cfg.d5_ratio:
            flags.append("bot_ua")
            reasons.append(f"UA bot/scraper/empty {prog}/{total} = {prog / total:.0%}")
            evidence["d5"] = {"programmatic_ua": prog, "total": total,
                              "uas": dict(profile.uas)}

    # D6 single_target
    if gate >= cfg.d6_min_gate and profile.top_paths and total:
        top_path, top_n = profile.top_paths.most_common(1)[0]
        share = top_n / total
        if share >= cfg.d6_share:
            flags.append("single_target")
            reasons.append(f"top path {top_path} = {share:.0%} of all requests")
            evidence["d6"] = {"top_path": top_path, "share": round(share, 3)}

    # D7 burst
    if total >= cfg.d7_min_total and profile.hours:
        hour, n = profile.hours.most_common(1)[0]
        share = n / total
        if share >= cfg.d7_share:
            flags.append("burst")
            reasons.append(f"hour {hour:02d}:00 = {share:.0%} of requests")
            evidence["d7"] = {"hour": hour, "share": round(share, 3)}

    # D8 probe_404
    if total >= cfg.d8_min_total:
        n404 = profile.statuses.get("404", 0)
        if n404 / total >= cfg.d8_ratio:
            flags.append("probe_404")
            reasons.append(f"404s {n404}/{total} = {n404 / total:.0%} (probing)")
            evidence["d8"] = {"404": n404}

    # D9 blocked_403
    if total >= cfg.d9_min_total:
        n403 = profile.statuses.get("403", 0)
        if n403 / total >= cfg.d9_ratio:
            flags.append("blocked_403")
            reasons.append(f"403s {n403}/{total} = {n403 / total:.0%} (already blocked, still hitting edge)")
            evidence["d9"] = {"403": n403}

    score = min(sum(DEFAULT_WEIGHTS[f] for f in flags), 100)
    return Verdict(ip=profile.ip, score=score, flags=tuple(flags),
                   reasons=reasons, evidence=evidence)