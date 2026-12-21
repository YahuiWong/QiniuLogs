"""qiniu-logs CLI — ping / scan (analysis) / push (blacklist upload).

The two-command contract:

- ``scan`` downloads one day of logs, runs the multi-dimensional analysis
  (profiles → dimensions → funnel) and writes ``out/scan-<day>.json``.
- ``push`` reads a report, takes the flagged candidates, merges them with the
  domain's current ipacl list and PUTs the full-overwrite result.

``push`` never touches the logs again; the report JSON is the boundary.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import typer

from . import __version__
from .analyze import scan_day
from .blacklist import extract_acl_values, merge_blacklist
from .client import DomainClient, FusionClient, QiniuAPIError
from .config import LOG_TZ, ConfigError, Settings
from .dimensions import AnalysisConfig
from .evidence import digest_rows, find_row, raw_scan, render_chain
from .profile import subnet_of

app = typer.Typer(
    help="Qiniu CDN log analyzer: multi-dimensional IP risk scoring + funnel "
         "cross-checks, blacklist push.",
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"qiniu-logs {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True,
        help="Show version and exit.",
    ),
) -> None:
    """Qiniu CDN log analyzer (run from the project root so .env is found)."""


def _load_settings(
    domains: str | None = None,
    threshold: int | None = None,
    min_score: int | None = None,
    gate_classes: str | None = None,
) -> Settings:
    overrides: dict = {}
    if domains:
        overrides["domains"] = domains
    if threshold is not None:
        overrides["threshold"] = threshold
    if min_score is not None:
        overrides["min_score"] = min_score
    if gate_classes:
        overrides["gate_classes"] = gate_classes
    try:
        return Settings.load(**overrides)
    except ConfigError as exc:
        typer.echo(f"config error: {exc}", err=True)
        raise typer.Exit(2) from exc


def _analysis_cfg(settings: Settings, classes: str | None) -> AnalysisConfig:
    gate = (
        tuple(c.strip() for c in classes.split(",") if c.strip())
        if classes else settings.gate_classes
    )
    return AnalysisConfig(
        threshold=settings.threshold,
        min_score=settings.min_score,
        gate_classes=gate,
    )


def _yesterday() -> str:
    return (datetime.now(ZoneInfo(LOG_TZ)) - timedelta(days=1)).strftime("%Y-%m-%d")


def _latest_report(out_dir: Path) -> Path | None:
    reports = sorted(out_dir.glob("scan-*.json"))
    return reports[-1] if reports else None


def _fail(exc: QiniuAPIError) -> None:
    """Clean exit for API errors (ping has its own richer checklist)."""
    typer.echo(f"FAILED: {exc}", err=True)
    if exc.status == 401:
        typer.echo(
            "\n401 BadToken — key pair rejected; see README troubleshooting "
            "(or run `qiniu-logs ping`)",
            err=True,
        )
    raise typer.Exit(1)


def _human_bytes(n: int) -> str:
    v = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if v < 1024 or unit == "GB":
            return f"{v:.0f} {unit}" if unit == "B" else f"{v:.1f} {unit}"
        v /= 1024


def build_candidates(
    data: dict,
    domain: str,
    min_count: int | None = None,
    min_score: int | None = None,
    subnet: int | None = None,
) -> list[tuple[str, dict]]:
    """(candidate IP/CIDR, report row) pairs from a report's flagged list.

    Filters: ``min_count`` (gate_total >=), ``min_score`` (score >=),
    ``subnet`` (fold IPv4 candidates into /N CIDRs, merging rows).
    """
    ddata = (data.get("domains") or {}).get(domain) or {}
    rows = [
        r for r in ddata.get("flagged_ips", [])
        if (min_count is None or r.get("gate_total", 0) >= min_count)
        and (min_score is None or r.get("score", 0) >= min_score)
    ]
    rows.sort(key=lambda r: (-r.get("score", 0), -r.get("gate_total", 0)))

    if not subnet:
        return [(r["ip"], r) for r in rows]

    merged: dict[str, dict] = {}
    for r in rows:
        cid = subnet_of(r["ip"], subnet) or r["ip"]
        tgt = merged.setdefault(cid, {
            "ip": cid, "score": 0, "gate_total": 0, "flags": [],
        })
        tgt["score"] = max(tgt["score"], r.get("score", 0))
        tgt["gate_total"] += r.get("gate_total", 0)
        for f in r.get("flags", []):
            if f not in tgt["flags"]:
                tgt["flags"].append(f)
    return [
        (cid, row)
        for cid, row in sorted(merged.items(),
                               key=lambda kv: (-kv[1]["score"], -kv[1]["gate_total"]))
    ]


def finalize_report(
    report: dict, cfg: AnalysisConfig, domains: list[str], subnet: int | None,
) -> dict:
    """Add generated_at + config block — the scan↔push↔evidence contract."""
    report["generated_at"] = datetime.now(ZoneInfo(LOG_TZ)).isoformat()
    report["config"] = {
        "threshold": cfg.threshold,
        "min_score": cfg.min_score,
        "gate_classes": list(cfg.gate_classes),
        "subnet": subnet,
        "domains": domains,
    }
    return report


def _print_domain(dom: str, d: dict) -> None:
    typer.echo(f"\n════ {dom} ════")
    typer.echo(
        f"files={d['file_count']} (fail {d['file_failures']})  "
        f"lines={d['line_count']} (parse-fail {d['parse_failures']})  "
        f"requests={d['requests']}  gate={d['gate_requests']}  "
        f"bytes={_human_bytes(d['bytes_sent'])}  ips={d['ip_count']}"
    )
    typer.echo("funnel:")
    for row in d["funnel"]["stages"]:
        drop = f" (-{row['drop_pct']}%)" if row.get("drop_pct") is not None else ""
        typer.echo(
            f"  {row['id']:<3} {row['desc']:<36} {row['ips']:>7} IPs{drop:>9}"
            f"  {row['requests']:>9} req  {_human_bytes(row['bytes'])}"
        )
    fr = d["funnel"]["flagged_row"]
    typer.echo(
        f"  {fr['id']:<3} {fr['desc']:<36} {fr['ips']:>7} IPs"
        f"  {fr['requests']:>9} req  {_human_bytes(fr['bytes'])}"
    )
    matrix = {k: v for k, v in d["funnel"]["evidence_matrix"].items() if v}
    if matrix:
        typer.echo("  evidence among F2: " + "  ".join(f"{k}={v}" for k, v in matrix.items()))
    for combo in d["funnel"]["cause_combos"][:5]:
        typer.echo(f"  combo {'+'.join(combo['combo'])} ×{combo['ips']} (e.g. {combo['example_ip']})")
    if d["flagged_ips"]:
        typer.echo("  top flagged:")
        for row in d["flagged_ips"][:10]:
            doc_n = (row.get("classes") or {}).get("doc", 0)
            typer.echo(
                f"    {row['ip']:>18}  score={row['score']:<4} gate={row['gate_total']:<6} "
                f"doc={doc_n:<4} [{', '.join(row['flags'][:4])}]"
            )
    if d.get("flagged_subnets"):
        typer.echo("  flagged subnets:")
        for row in d["flagged_subnets"][:10]:
            typer.echo(
                f"    {row['ip']:>18}  score={row['score']:<4} gate={row['gate_total']:<6}"
            )


@app.command()
def ping(
    day: str | None = typer.Option(None, "--day", "-d",
                                   help="YYYY-MM-DD (default: yesterday, Asia/Shanghai)"),
) -> None:
    """Verify AK/SK + API reachability: list log files for the first domain."""
    settings = _load_settings()
    day = day or _yesterday()
    fusion = FusionClient(settings.access_key, settings.secret_key)
    try:
        data = fusion.list_logs(day, settings.domains[:1])
    except QiniuAPIError as exc:
        typer.echo(f"FAILED: {exc}", err=True)
        if exc.status == 401:
            typer.echo(
                "\n401 BadToken checklist:\n"
                "  1. compare QINIU_ACCESS_KEY / QINIU_SECRET_KEY with\n"
                "     https://portal.qiniu.com/developer/user/key (regenerate if unsure)\n"
                "  2. no truncation / stray whitespace when copying (AK & SK are 40 chars)\n"
                "  3. the keys must belong to the account that owns these CDN domains",
                err=True,
            )
        raise typer.Exit(1) from exc
    finally:
        fusion.close()

    files = sum(len(v or []) for v in data.values())
    typer.echo(f"OK — {settings.domains[0]} @ {day}: {files} log file(s)")
    for domain, fl in data.items():
        for fi in (fl or [])[:5]:
            typer.echo(f"  {fi.get('name')}  ({fi.get('size')} B)")


@app.command("scan")
def scan(
    day: str | None = typer.Option(None, "--day", "-d",
                                   help="YYYY-MM-DD (default: yesterday, Asia/Shanghai)"),
    domains: str | None = typer.Option(None, "--domains",
                                       help="override env list (comma/semicolon separated)"),
    threshold: int | None = typer.Option(None, "--threshold", "-t",
                                         help="gate: gate-class requests/day (default: env, 50)"),
    min_score: int | None = typer.Option(None, "--min-score",
                                         help="flag cutoff on risk score (default: env, 40)"),
    classes: str | None = typer.Option(None, "--classes",
                                       help="gate classes, e.g. 'font' or 'font,css,img' "
                                            "(default: font,css,js,img)"),
    subnet: int | None = typer.Option(None, "--subnet",
                                      help="also aggregate flagged IPs into /N subnets"),
    out: str | None = typer.Option(None, "--out", "-o",
                                   help="report path (default: out/scan-<day>.json)"),
) -> None:
    """Analyze one day of logs: stream-parse → per-IP profiles → dimensions → funnel."""
    settings = _load_settings(domains, threshold, min_score, classes)
    cfg = _analysis_cfg(settings, classes)
    day = day or _yesterday()
    out_path = Path(out) if out else settings.out_dir / f"scan-{day}.json"

    typer.echo(
        f"scan day={day} domains={len(settings.domains)} "
        f"gate_classes={','.join(cfg.gate_classes)} threshold={cfg.threshold} "
        f"min_score={cfg.min_score}"
    )
    fusion = FusionClient(settings.access_key, settings.secret_key)
    try:
        report = scan_day(
            fusion, day, settings.domains, cfg,
            progress=lambda m: typer.echo(m), subnet=subnet,
        )
    finally:
        fusion.close()

    finalize_report(report, cfg, settings.domains, subnet)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))

    for dom, d in report["domains"].items():
        _print_domain(dom, d)
    t = report["totals"]
    typer.echo(
        f"\nTOTAL ips={t['ips']} requests={t['requests']} gate={t['gate_requests']} "
        f"bytes={_human_bytes(t['bytes'])} flagged={t['flagged']}"
    )
    typer.echo(f"report -> {out_path}")


@app.command()
def push(
    domain: str = typer.Argument(..., help="CDN domain whose blacklist to update"),
    report: str | None = typer.Option(None, "--report", "-r",
                                      help="scan report JSON (default: newest out/scan-*.json)"),
    min_count: int | None = typer.Option(None, "--min-count",
                                         help="only push candidates with gate_total >= N"),
    min_score: int | None = typer.Option(None, "--min-score",
                                         help="only push candidates with score >= N "
                                              "(default: report config)"),
    subnet: int | None = typer.Option(None, "--subnet",
                                      help="fold candidate IPs into /N CIDRs"),
    yes: bool = typer.Option(False, "--yes", "-y", help="skip confirmation"),
    dry_run: bool = typer.Option(False, "--dry-run", help="show the plan, do not PUT"),
) -> None:
    """Upload: report flagged IPs → merge with current ipacl → full-overwrite PUT.

    The ipacl API is full-overwrite (max 500 entries): the plan keeps every
    existing entry and appends new candidates. ~5-10 min to propagate.
    """
    settings = _load_settings()
    report_path = Path(report) if report else _latest_report(settings.out_dir)
    if not report_path or not report_path.exists():
        typer.echo(
            "no scan report found — run `qiniu-logs scan` first, or pass --report",
            err=True,
        )
        raise typer.Exit(2)

    data = json.loads(report_path.read_text())
    if domain not in (data.get("domains") or {}):
        have = ", ".join((data.get("domains") or {}).keys()) or "(none)"
        typer.echo(f"domain {domain!r} not in {report_path} — report has: {have}", err=True)
        raise typer.Exit(2)

    rcfg = data.get("config") or {}
    if min_score is None:
        min_score = rcfg.get("min_score", settings.min_score)
    candidates = build_candidates(data, domain, min_count, min_score, subnet)

    dc = DomainClient(settings.access_key, settings.secret_key)
    try:
        try:
            current_resp = dc.get_ipacl(domain)
        except QiniuAPIError as exc:
            if exc.status != 404:
                _fail(exc)
            typer.echo(f"(GET ipacl {domain}: 404 — treating as empty)", err=True)
            current_resp = {}
        plan = merge_blacklist(extract_acl_values(current_resp), [c for c, _ in candidates])

        typer.echo(f"report    : {report_path} (day={data.get('day')})")
        typer.echo(f"domain    : {domain}   filters: min_count={min_count} "
                   f"min_score={min_score} subnet={subnet}")
        typer.echo(f"current   : {len(plan['current'])} entries")
        typer.echo(f"candidates: {len(plan['candidates'])}")
        typer.echo(f"to add    : {len(plan['added'])}")
        row_by_ip = dict(candidates)
        for ip in plan["added"][:20]:
            row = row_by_ip.get(ip, {})
            flags = ", ".join(row.get("flags", []))
            typer.echo(f"  + {ip:<24} score={row.get('score', '?'):<4} "
                       f"gate={row.get('gate_total', '?'):<6} [{flags}]")
        if len(plan["added"]) > 20:
            typer.echo(f"  ... ({len(plan['added']) - 20} more)")
        if plan["overflow"]:
            typer.echo(
                f"! overflow (cap {plan['cap']}): {len(plan['overflow'])} dropped, "
                f"e.g. {plan['overflow'][:3]}",
                err=True,
            )
        typer.echo(f"final     : {len(plan['final'])} entries")

        if dry_run:
            typer.echo("(dry-run — nothing pushed)")
            return
        if not yes and not typer.confirm(f"PUT {len(plan['final'])} entries to {domain}?"):
            typer.echo("aborted")
            return
        try:
            result = dc.set_ipacl(domain, plan["final"])
        except QiniuAPIError as exc:
            _fail(exc)
        typer.echo(f"pushed: {json.dumps(result, ensure_ascii=False)[:300]}")
    finally:
        dc.close()


@app.command("evidence")
def evidence(
    ip: str | None = typer.Argument(
        None, help="IP or CIDR (omit → digest of every flagged IP in the report)"),
    report: str | None = typer.Option(None, "--report", "-r",
                                      help="scan report JSON (default: newest out/scan-*.json)"),
    domain: str | None = typer.Option(None, "--domain", "-d",
                                      help="restrict the lookup to one domain"),
    use_raw: bool = typer.Option(True, "--raw/--no-raw",
                                 help="re-stream the day's logs for line-level proof"),
    samples: int = typer.Option(5, "--samples", "-n",
                                help="max raw sample lines to print"),
    day: str | None = typer.Option(None, "--day",
                                   help="raw re-fetch day (default: the report's day)"),
) -> None:
    """Print the evidence chain for one flagged IP — verdict, funnel path,
    per-dimension evidence, profile distributions, cause combo, and (with
    --raw) the original log lines re-streamed and cross-checked against the
    report row. No IP → a ranked digest of everything the scan flagged."""
    settings = _load_settings()
    report_path = Path(report) if report else _latest_report(settings.out_dir)
    if not report_path or not report_path.exists():
        typer.echo(
            "no scan report found — run `qiniu-logs scan` first, or pass --report",
            err=True,
        )
        raise typer.Exit(2)
    data = json.loads(report_path.read_text())
    cfg = data.get("config") or {}

    # -- digest mode ----------------------------------------------------------
    if not ip:
        rows = digest_rows(data)
        if not rows:
            typer.echo(f"no flagged IPs in {report_path}")
            return
        typer.echo(f"flagged in {report_path.name} (day={data.get('day')}) — {len(rows)} total:")
        for r in rows:
            tag = " [subnet]" if r.get("_subnet") else ""
            reason = (r.get("reasons") or ["—"])[0]
            typer.echo(
                f"  {r.get('_domain', '?'):<26} {r['ip']:>18}{tag}  "
                f"score={r.get('score', 0):<4} gate={r.get('gate_total', 0):<6} "
                f"[{', '.join(r.get('flags', [])[:4])}]"
            )
            typer.echo(f"  {'':<26} ↳ {reason[:110]}")
        return

    # -- deep-dive mode ---------------------------------------------------------
    found = find_row(data, ip, domain)
    if not found:
        have = ", ".join((data.get("domains") or {}).keys()) or "(none)"
        typer.echo(
            f"{ip!r} not in {report_path} (flagged/top lists) — domains in report: {have}",
            err=True,
        )
        typer.echo(
            "hint: check the report's funnel — it may have dropped below the "
            "gate/threshold/min-score cutoffs",
            err=True,
        )
        raise typer.Exit(1)
    dom, row = found

    raw_stats = None
    if use_raw and "/" not in ip:
        raw_day = day or data.get("day")
        fusion = FusionClient(settings.access_key, settings.secret_key)
        try:
            listing = fusion.list_logs(raw_day, [dom])
            files = sorted(listing.get(dom) or [], key=lambda f: f.get("name", ""))
            raw_stats = raw_scan(
                files, fusion.stream_lines, ip,
                frozenset(d.lower() for d in settings.domains),
            )
            raw_stats["samples"] = raw_stats["samples"][:samples]
        except QiniuAPIError as exc:
            typer.echo(f"(raw proof skipped: {exc})", err=True)
        finally:
            fusion.close()

    typer.echo(f"report: {report_path} (day={data.get('day')})")
    typer.echo(render_chain(data, dom, row, cfg, raw=raw_stats))