"""Unified blacklist push — one target list, every domain, merge-safe.

``qiniu-logs push <domain>`` only knows REPORT-flagged candidates; the
wide-rotation farms (each address below the gate-50 threshold) never get
flagged, so they live in the curated ``blocklist.txt`` instead. This tool
merges, per domain:

    final = current ∪ targets [∪ report-flagged (subnet-folded)]

with the same ``merge_blacklist`` the CLI push uses (full overwrite, cap 500,
existing entries always kept — safe against console edits landing in
between), PUTs **only when something is actually added** (idempotent — safe
for an hourly cron), and re-GETs after every PUT to verify what the API
actually stored (the verify is the anchor; a code-wrapped 200 quirk can't
fool it).

Usage (project root, .env present)::

    uv run python tools/push_all.py                      # dry-run: plan for all domains
    uv run python tools/push_all.py --go                 # push the plan
    uv run python tools/push_all.py --go --subnet 64 \
        --report out/scan-2026-12-21.json                # + report-flagged candidates
    uv run python tools/push_all.py --domains blog.yahui.wang,static.yahui.wang

``blocklist.txt`` is **pure payload**: one IP/CIDR per line, no comments —
Qiniu's ipacl only accepts IP/CIDR values (``#``-prefixed lines are rejected
by the API/console). The parser still strips ``#`` comments if one is ever
added back, and ``dedupe``'s normalize step drops anything unparseable as a
backstop. Annotated documentation of every entry lives in the README.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from qiniu_logs.blacklist import dedupe, extract_acl_values, merge_blacklist
from qiniu_logs.client import DomainClient, QiniuAPIError
from qiniu_logs.cli import build_candidates
from qiniu_logs.config import Settings


def load_targets(path: Path) -> list[str]:
    out = []
    for line in path.read_text().splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            out.append(entry)
    return dedupe(out)


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Merge target entries (+ optional report candidates) with every "
                    "domain's current ipacl and full-overwrite PUT."
    )
    ap.add_argument("--file", default="blocklist.txt", help="target entries file")
    ap.add_argument("--report", default=None, help="scan report JSON (flagged candidates)")
    ap.add_argument("--subnet", type=int, default=None, help="fold report candidates into /N")
    ap.add_argument("--min-score", type=int, default=None, help="override report min_score")
    ap.add_argument("--domains", default=None, help="comma/semicolon list (default: .env)")
    ap.add_argument("--go", action="store_true", help="PUT (default: dry-run plan only)")
    args = ap.parse_args()

    settings = Settings.load()
    domains = settings.domains
    if args.domains:
        domains = [d.strip() for d in args.domains.replace(";", ",").split(",") if d.strip()]

    targets = load_targets(Path(args.file))
    report_data = None
    if args.report:
        report_data = json.loads(Path(args.report).read_text())
        rcfg = report_data.get("config") or {}
        if args.min_score is None:
            args.min_score = rcfg.get("min_score", settings.min_score)

    print(f"targets : {len(targets)} entries from {args.file}")
    if report_data:
        print(f"report  : {args.report} (day={report_data.get('day')}) "
              f"subnet={args.subnet} min_score={args.min_score}")
    print(f"mode    : {'PUT' if args.go else 'DRY-RUN'}   domains={len(domains)}")

    dc = DomainClient(settings.access_key, settings.secret_key)
    pushed = verified = skipped = failed = 0
    try:
        for dom in domains:
            print(f"\n=== {dom} ===", flush=True)
            try:
                current = extract_acl_values(dc.get_ipacl(dom))
            except QiniuAPIError as exc:
                if exc.status != 404:
                    raise
                print("  (GET detail: 404 — treating current as empty)")
                current = []

            cands = list(targets)
            if report_data:
                cands += [ip for ip, _ in build_candidates(
                    report_data, dom, None, args.min_score, args.subnet)]
            plan = merge_blacklist(current, cands)

            tgt_set = set(targets)
            extra = [v for v in plan["current"] if v not in tgt_set]
            print(f"  current : {len(plan['current'])}")
            print(f"  added   : {len(plan['added'])}")
            for v in plan["added"]:
                print(f"    + {v}")
            if plan["overflow"]:
                print(f"  ! overflow (cap {plan['cap']}): {len(plan['overflow'])} dropped")
            print(f"  final   : {len(plan['final'])}")
            if extra:
                print(f"  (kept beyond targets: {len(extra)} — union semantics)")

            if not args.go:
                continue
            if not plan["added"]:
                print("  (no change — PUT skipped)")
                skipped += 1
                continue

            ok_put = True
            try:
                result = dc.set_ipacl(dom, plan["final"])
                print(f"  PUT     : {json.dumps(result, ensure_ascii=False)[:200]}")
            except QiniuAPIError as exc:
                ok_put = exc.status == 200  # 200 + non-JSON / code-wrapper quirk
                print(f"  PUT     : HTTP {exc.status} — {exc.body[:160]!r}")
            if not ok_put:
                failed += 1
                continue

            after = extract_acl_values(dc.get_ipacl(dom))
            want = {v for v in plan["final"]}
            got = {v for v in after}
            if got == want:
                print(f"  verify  : OK {len(got)}/{len(want)} entries match")
                verified += 1
            else:
                print(f"  verify  : MISMATCH got={len(got)} want={len(want)} "
                      f"missing={sorted(want - got)[:5]} extra={sorted(got - want)[:5]}")
            pushed += 1
    finally:
        dc.close()

    print(f"\nSUMMARY: put={pushed} verified={verified} no-change={skipped} "
          f"failed={failed} of {len(domains)} domains")
    return 0 if (failed == 0 and verified == pushed) else 1


if __name__ == "__main__":
    sys.exit(main())