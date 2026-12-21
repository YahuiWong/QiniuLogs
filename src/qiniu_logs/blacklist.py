"""IP blacklist merge/validate — api.qiniu.com domain ipacl (max 500 entries).

The ipacl API is **full overwrite**: every PUT replaces the whole list. So the
merge plan keeps all existing entries and appends new candidates up to the cap.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Iterable

IP_ACL_MAX = 500


def normalize(value: str) -> str:
    """Validate one entry; CIDRs canonicalize ('10.0.0.7/24' -> '10.0.0.0/24')."""
    v = value.strip()
    if "/" in v:
        return str(ipaddress.ip_network(v, strict=False))
    return str(ipaddress.ip_address(v))


def dedupe(values: Iterable[str]) -> list[str]:
    """Order-preserving dedupe; silently drops unparseable entries."""
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        try:
            n = normalize(v)
        except ValueError:
            continue
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def merge_blacklist(
    current: list[str],
    candidates: list[str],
    cap: int = IP_ACL_MAX,
) -> dict[str, Any]:
    cur = dedupe(current)
    cur_set = set(cur)
    cand = [c for c in dedupe(candidates) if c not in cur_set]
    room = max(cap - len(cur), 0)
    added, overflow = cand[:room], cand[room:]
    return {
        "current": cur,
        "candidates": cand,
        "added": added,
        "overflow": overflow,
        "final": cur + added,
        "cap": cap,
    }


def extract_acl_values(resp: Any) -> list[str]:
    """Best-effort extraction of current values from an ipacl read response.

    Schema pinned live 2026-12-19: ``GET /domain/{d}`` detail → ``ipACL`` =
    ``{"ipACLType": "black", "ipACLValues": [...]}`` (no dedicated GET ipacl
    route exists). Also copes with bare lists, ``{"ipACLValues": [...]}``,
    ``{"data": {...}}`` wrappers and dict entries.
    """
    items: Any
    if isinstance(resp, list):
        items = resp
    elif isinstance(resp, dict):
        items = None
        for key in ("ipACLValues", "ipaclValues", "values", "ips"):
            if isinstance(resp.get(key), list):
                items = resp[key]
                break
        if items is None:
            nested = resp.get("ipACL")
            if isinstance(nested, dict):
                return extract_acl_values(nested)
            inner = resp.get("data")
            if isinstance(inner, (list, dict)):
                return extract_acl_values(inner)
            items = []
    else:
        items = []

    out: list[str] = []
    for x in items:
        if isinstance(x, str):
            out.append(x)
        elif isinstance(x, dict):
            for key in ("ip", "value", "cidr", "ipCidr"):
                if isinstance(x.get(key), str):
                    out.append(x[key])
                    break
    return out