"""Family × blocklist coverage map — the 漏网之鱼 detector.

``probe.py`` census mode shows the top-10 family leaderboards; this rolls the
*whole* population up and asks the only question that matters for enforcement:
**which families are still flowing, and are they covered by blocklist.txt?**

- per-address containment check against every blocklist CIDR (so a /24 inside
  a blocked /16 counts as covered, a single-IP entry only covers that IP, and
  partially-covered families like 183.131.178.0/24 split correctly)
- doubles as enforcement verification: blocklist entries with traffic today are
  the pre-block window (blocked later that day); entries 100% 403 are the
  older blocks doing their job
- uncovered families carry the pattern evidence: 200/403 split, address band,
  hour spread, UA rotation, path targets, referer mix
- provider-level cluster rollup of the uncovered tail (v4 /8, v6 /32) to spot
  cloud ranges that don't show up as one family
- Qiniu's own test network is excluded and counted (Q-uc-client UA, the docs'
  example UA, fetching qiniu_do_not_delete_*.gif markers from rotating
  residential-family points — sweep + same-second burst modes): vendor
  verification traffic, not fish

Usage (project root, needs .env)::

    uv run python tools/family_map.py 2026-12-21 blog.yahui.wang        # min_req=3
    uv run python tools/family_map.py 2026-12-21 www.yahui.wang 1
    uv run python tools/family_map.py 2026-12-21 blog.yahui.wang 3 5    # hours >= 05 only
"""
import sys, collections, statistics, ipaddress
from pathlib import Path
from qiniu_logs.client import FusionClient, DomainClient
from qiniu_logs.blacklist import extract_acl_values
from qiniu_logs.logparse import parse_line
from qiniu_logs.classify import referer_class, ua_class

day, domain = sys.argv[1], sys.argv[2]
MIN_REQ = int(sys.argv[3]) if len(sys.argv) > 3 else 3
HOUR_FROM = int(sys.argv[4]) if len(sys.argv) > 4 else None  # inclusive hour floor

# ---- env / blocklist / live acl ----
env = {}
for line in Path(".env").read_text().splitlines():
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
DOMS = frozenset(d.strip() for d in env.get("QINIU_DOMAINS", "").replace(";", ",").split(",") if d.strip())

NETS = []
for line in Path("blocklist.txt").read_text().splitlines():
    s = line.strip()
    if s and not s.startswith("#"):
        NETS.append(ipaddress.ip_network(s, strict=False))

dc = DomainClient(env["QINIU_ACCESS_KEY"], env["QINIU_SECRET_KEY"])
live = extract_acl_values(dc.get_ipacl(domain))
live_set, bl_set = set(live), {str(n) for n in NETS}
dc.close()

fc = FusionClient(env["QINIU_ACCESS_KEY"], env["QINIU_SECRET_KEY"])
files = fc.list_logs(day, [domain]).get(domain) or []
win = f" | window: hr>={HOUR_FROM:02d}" if HOUR_FROM is not None else ""
print(f"=== {day} {domain}: {len(files)} files{win} | blocklist.txt={len(NETS)} entries | live ipacl={len(live)} entries ===")
missing = bl_set - live_set
extra = live_set - bl_set
print(f"live-vs-blocklist: missing={sorted(missing) or '-'} extra={sorted(extra) or '-'}")

# ---- pass 1: per-address stats ----
addr = {}
bad_ip = 0
test_req = 0
for f in files:
    for line in fc.stream_lines(f["url"]):
        e = parse_line(line)
        if e is None:
            continue
        if HOUR_FROM is not None and (e.ts is None or e.ts.hour < HOUR_FROM):
            continue
        # Qiniu's own test network: Q-uc-client UA (the docs' example UA) fetching
        # qiniu_do_not_delete_*.gif markers from rotating residential-family points
        # (sweep mode + 6-point same-second burst mode). Not fish — excluded, counted.
        if e.user_agent == "Q-uc-client" or e.path.startswith("/qiniu_do_not_delete"):
            test_req += 1
            continue
        try:
            ipaddress.ip_address(e.ip)
        except ValueError:
            bad_ip += 1
            continue
        a = addr.get(e.ip)
        if a is None:
            a = addr[e.ip] = {"req": 0, "st": collections.Counter(), "bytes": 0,
                              "hours": set(), "uas": collections.Counter(), "ua_set": set(),
                              "paths": collections.Counter(), "refs": collections.Counter()}
        a["req"] += 1
        a["st"][e.status] += 1
        a["bytes"] += e.size
        a["hours"].add(e.ts.hour if e.ts else -1)
        a["uas"][e.user_agent] += 1
        a["ua_set"].add(e.user_agent)
        a["paths"][e.path] += 1
        a["refs"][e.referer] += 1
fc.close()
if bad_ip:
    print(f"!! {bad_ip} unparsable IPs skipped")
if test_req:
    print(f"test traffic excluded: {test_req} req (Q-uc-client / qiniu_do_not_delete_* markers)")

def fam_net(a):
    return ipaddress.ip_network(f"{a}/{'64' if a.version == 6 else '24'}", strict=False)

def cluster_net(a):
    return ipaddress.ip_network(f"{a}/{'32' if a.version == 6 else '8'}", strict=False)

def best_cover(a):
    """Most specific blocklist net containing a (None if uncovered)."""
    hits = [n for n in NETS if a in n]
    return max(hits, key=lambda n: n.prefixlen) if hits else None

# ---- pass 2: family rollup + coverage split ----
fams = {}
for ip, a in addr.items():
    na = ipaddress.ip_address(ip)
    cov = best_cover(na) is not None
    fk = fam_net(na)
    fm = fams.get(fk)
    if fm is None:
        fm = fams[fk] = {"req": 0, "r200": 0, "r403": 0, "bytes": 0, "hours": set(),
                         "uas": collections.Counter(), "ua_set": set(),
                         "paths": collections.Counter(), "refs": collections.Counter(),
                         "addrs": 0, "uaddrs": 0, "ureq": 0, "ur200": 0, "ur403": 0,
                         "uband": [], "covered_only": cov}
    fm["req"] += a["req"]
    fm["r200"] += a["st"].get(200, 0)
    fm["r403"] += a["st"].get(403, 0)
    fm["bytes"] += a["bytes"]
    fm["hours"] |= a["hours"]
    fm["uas"] += a["uas"]
    fm["ua_set"] |= a["ua_set"]
    fm["paths"] += a["paths"]
    fm["refs"] += a["refs"]
    fm["addrs"] += 1
    if not cov:
        fm["uaddrs"] += 1
        fm["ureq"] += a["req"]
        fm["ur200"] += a["st"].get(200, 0)
        fm["ur403"] += a["st"].get(403, 0)
        fm["uband"].append(a["req"])

# ---- blocklist entries with traffic today (enforcement verify) ----
hits = {}
for ip, a in addr.items():
    na = ipaddress.ip_address(ip)
    bn = best_cover(na)
    if bn is None:
        continue
    h = hits.setdefault(bn, {"req": 0, "r200": 0, "r403": 0, "addrs": 0, "hours": set()})
    h["req"] += a["req"]
    h["r200"] += a["st"].get(200, 0)
    h["r403"] += a["st"].get(403, 0)
    h["addrs"] += 1
    h["hours"] |= a["hours"]

print(f"\n## blocklist entries with traffic today (enforcement verify)")
print(f"  {'entry':<26} {'req':>5} {'200':>5} {'403':>5} {'addrs':>6}  hours")
for bn in sorted(hits, key=lambda n: -hits[n]["req"]):
    h = hits[bn]
    hrs = sorted(h["hours"])
    print(f"  {str(bn):<26} {h['req']:>5} {h['r200']:>5} {h['r403']:>5} {h['addrs']:>6}  "
          f"{hrs[0]:02d}-{hrs[-1]:02d}" if hrs else f"  {str(bn):<26}")

# ---- uncovered families (the漏网之鱼 table) ----
unc = [(fk, fm) for fk, fm in fams.items() if fm["ureq"] >= MIN_REQ]
unc.sort(key=lambda kv: (-kv[1]["ur200"], -kv[1]["ureq"]))
tot_unc = sum(fm["ureq"] for fm in fams.values() if fm["uaddrs"])
print(f"\n## uncovered families (ureq>={MIN_REQ}), by uncovered 200s — {len(unc)} shown, "
      f"{tot_unc} uncovered req total")
for fk, fm in unc:
    band = f"{min(fm['uband'])}/{statistics.median(fm['uband'])}/{max(fm['uband'])}" if fm["uband"] else "-"
    hrs = sorted(fm["hours"])
    uas_top = fm["uas"].most_common(2)
    refs_mix = collections.Counter()
    for ref, c in fm["refs"].items():
        refs_mix[referer_class(ref, DOMS)] += c
    paths_top = fm["paths"].most_common(3)
    print(f"\n  {str(fk):<26} ureq={fm['ureq']:>5} (200:{fm['ur200']:>5} 403:{fm['ur403']:>4}) "
          f"| famreq={fm['req']:>5} (200:{fm['r200']:>5} 403:{fm['r403']:>5})")
    print(f"    addrs {fm['uaddrs']}/{fm['addrs']}  band={band}  hrs={hrs[0]:02d}-{hrs[-1]:02d}({len(hrs)})  "
          f"UA:{len(fm['ua_set'])} distinct  refs={dict(refs_mix.most_common(3))}  B={fm['bytes']/2**20:.1f}MB")
    print(f"    topUA: {uas_top[0][0][:100] if uas_top else '-'}" + (f"  (+{uas_top[1][1]}× {uas_top[1][0][:60]})" if len(uas_top) > 1 else ""))
    print(f"    paths: " + ", ".join(f"{c}×{p[:58]}" for p, c in paths_top))

# ---- cluster rollup of the uncovered tail ----
clusters = {}
for ip, a in addr.items():
    na = ipaddress.ip_address(ip)
    if best_cover(na) is not None:
        continue
    cn = cluster_net(na)
    c = clusters.setdefault(cn, {"req": 0, "r200": 0, "addrs": 0})
    c["req"] += a["req"]
    c["r200"] += a["st"].get(200, 0)
    c["addrs"] += 1
print(f"\n## uncovered clusters (v4 /8, v6 /32), by req")
for cn in sorted(clusters, key=lambda n: -clusters[n]["req"]):
    c = clusters[cn]
    print(f"  {str(cn):<22} req={c['req']:>5} 200={c['r200']:>5} addrs={c['addrs']:>4}")

# ---- noise floor ----
noise_addrs = sum(1 for fm in fams.values() if fm["uaddrs"] and fm["ureq"] < MIN_REQ)
noise_req = sum(fm["ureq"] for fm in fams.values() if fm["uaddrs"] and fm["ureq"] < MIN_REQ)
print(f"\nnoise floor: {noise_addrs} addrs / {noise_req} req in uncovered families < {MIN_REQ} req")