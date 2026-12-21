"""Population-level raw log probe — the companion to ``evidence --raw``.

``evidence <ip> --raw`` re-streams a day to cross-check ONE IP's report row.
This script answers the *population* questions the report can't (it keeps only
top-50 + flagged rows):

- farm/subnet anatomy: hourly 200-vs-403 timeline (when did an ipacl block
  take effect?), per-address request band, zero-403 leakers
- full census: v6 /64 + v4 /24 leaderboards by requests / bytes / 403s
- domain-wide status / UA / referer mixes and top paths

Usage (from the project root, needs .env + qiniu_logs importable)::

    uv run python tools/probe.py 2026-12-20 blog.yahui.wang "240e:946:6002:200::/64"
    uv run python tools/probe.py 2026-12-20 blog.yahui.wang            # no filter -> census
    uv run python tools/probe.py 2026-12-20 static.yahui.wang "" 3     # first 3 files only

Filter: contains "/" -> exact CIDR network match (strict=False); otherwise a
bare text prefix (startswith). Empty/omitted -> no filter (census mode).

Known pitfall (fixed 2026-12-21): detect the CIDR form with ``"/" in filt``,
NOT ``filt.endswith("/")`` — "…::/64" ends with the prefix digits, and the
old check silently degraded to a startswith match that rejected everything.
"""
import sys, collections, statistics, ipaddress
from pathlib import Path
from qiniu_logs.client import FusionClient
from qiniu_logs.logparse import parse_line
from qiniu_logs.classify import referer_class, ua_class

day, domain = sys.argv[1], sys.argv[2]
filt = sys.argv[3] if len(sys.argv) > 3 else ""
max_files = int(sys.argv[4]) if len(sys.argv) > 4 else 0
NET = ipaddress.ip_network(filt, strict=False) if "/" in filt else None
PRE = filt if filt and "/" not in filt else None

env = {}
for line in Path(".env").read_text().splitlines():
    line = line.strip()
    if line and not line.startswith("#") and "=" in line:
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip().strip('"').strip("'")
DOMS = frozenset(d.strip() for d in env.get("QINIU_DOMAINS", "").replace(";", ",").split(",") if d.strip())

fc = FusionClient(env["QINIU_ACCESS_KEY"], env["QINIU_SECRET_KEY"])
files = fc.list_logs(day, [domain]).get(domain) or []
if max_files:
    files = files[:max_files]
print(f"=== {day} {domain}: {len(files)} files | filter={filt or '(none)'} ===", flush=True)

def fam_key(ip):
    if ":" in ip:
        return ":".join(ip.split(":")[:4]) + "::/64"
    return ".".join(ip.split(".")[:3]) + ".0/24"

hours = collections.defaultdict(lambda: [0, 0, 0, 0])  # req, 200, 403, other
hbytes = collections.defaultdict(int)
stbytes = collections.Counter()
stcount = collections.Counter()
addr = {}
uas = collections.Counter()
uaclass = collections.Counter()
refs = collections.Counter()
paths = collections.Counter()
fam_req = collections.Counter()
fam_bytes = collections.Counter()
fam_403 = collections.Counter()
n = seen = tot_bytes = 0
empty_files = []

for f in files:
    fl = 0
    for line in fc.stream_lines(f["url"]):
        seen += 1
        fl += 1
        e = parse_line(line)
        if e is None:
            continue
        ip = e.ip
        if NET is not None:
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if a.version != NET.version or a not in NET:
                continue
        elif PRE is not None and not ip.startswith(PRE):
            continue

        n += 1
        tot_bytes += e.size
        h = e.ts.hour if e.ts else -1
        cell = hours[h]
        cell[0] += 1
        if e.status == 200: cell[1] += 1
        elif e.status == 403: cell[2] += 1
        else: cell[3] += 1
        hbytes[h] += e.size
        stbytes[e.status] += e.size
        stcount[e.status] += 1
        a = addr.get(ip)
        if a is None:
            a = addr[ip] = {"req": 0, "st": collections.Counter(), "bytes": 0,
                            "paths": collections.Counter(), "uas": set(),
                            "hours": set(), "refs": collections.Counter()}
        a["req"] += 1
        a["st"][e.status] += 1
        a["bytes"] += e.size
        a["paths"][e.path] += 1
        a["uas"].add(e.user_agent)
        a["hours"].add(h)
        a["refs"][e.referer] += 1
        uas[e.user_agent] += 1
        uaclass[ua_class(e.user_agent)] += 1
        refs[referer_class(e.referer, DOMS)] += 1
        paths[e.path] += 1
        fk = fam_key(ip)
        fam_req[fk] += 1
        fam_bytes[fk] += e.size
        if e.status == 403:
            fam_403[fk] += 1
    if fl == 0:
        empty_files.append(f["name"])

print(f"\nTOTAL seen={seen} matched={n}  bytes={tot_bytes/2**30:.3f}GB  addrs={len(addr)}  distinct_uas={len(uas)}")
if empty_files:
    print(f"!! {len(empty_files)} EMPTY-STREAM files: {empty_files[:6]}")
print(f"statuses: {dict(stcount.most_common())}")
print("bytes by status: " + ", ".join(f"{s}:{b/2**20:.1f}MB" for s, b in stbytes.most_common()))
print(f"ua_class: {dict(uaclass.most_common())}")
print(f"referer_class: {dict(refs.most_common())}")
print("top UA strings:")
for ua_s, c in uas.most_common(5):
    print(f"  {c:>7}  {ua_s[:115]}")

print("\nhourly  (hr:  req  200  403  other | MB):")
for h in sorted(hours):
    r, s2, s4, so = hours[h]
    print(f"  {h:02d}: {r:>6} {s2:>6} {s4:>6} {so:>5} | {hbytes[h]/2**20:9.1f}")

print("\ntop paths:")
for p, c in paths.most_common(8):
    print(f"  {c:>7}  {p[:95]}")

if not filt:
    top300 = fam_req.most_common(300)
    print("\nv6 /64 census top-10 by req:")
    for k, c in [(k, c) for k, c in top300 if "::" in k][:10]:
        print(f"  {c:>7}  {k}")
    print("v4 /24 census top-10 by req:")
    for k, c in [(k, c) for k, c in top300 if ".0/24" in k][:10]:
        print(f"  {c:>7}  {k}")
    print("family census top-10 by BYTES:")
    for k, c in fam_bytes.most_common(10):
        print(f"  {c/2**20:>9.1f}MB  {k}  (req={fam_req[k]})")
    print("403 families top-10:")
    for k, c in fam_403.most_common(10):
        print(f"  {c:>7}  {k}  (of {fam_req[k]} req)")

reqs = sorted(x["req"] for x in addr.values())
if reqs:
    print(f"\naddr band: min={reqs[0]} med={statistics.median(reqs)} max={reqs[-1]}  (n={len(addr)})")

print("\ntop addrs by req:")
for ip, a in sorted(addr.items(), key=lambda kv: -kv[1]["req"])[:15]:
    tp = a["paths"].most_common(1)[0][0][:62] if a["paths"] else "-"
    print(f"  {ip:<40} req={a['req']:>5} st={dict(a['st'])} B={a['bytes']/2**20:8.1f}MB hrs={len(a['hours']):>2} uas={len(a['uas']):>5} path={tp}")

if NET is not None or PRE is not None:
    full403 = sum(1 for a in addr.values() if a["st"].get(403, 0) == a["req"])
    mix = sum(1 for a in addr.values() if 0 < a["st"].get(403, 0) < a["req"])
    pure = sum(1 for a in addr.values() if a["st"].get(403, 0) == 0)
    print(f"\n403 coverage: 100%x403={full403}  mixed={mix}  zero403={pure}  of {len(addr)} addrs")
    leak = sorted(((ip, a) for ip, a in addr.items() if a["st"].get(403, 0) == 0),
                  key=lambda kv: -kv[1]["req"])
    if leak:
        print("zero-403 addrs (top 12):")
        for ip, a in leak[:12]:
            print(f"  {ip:<40} req={a['req']:>4} st={dict(a['st'])} hrs={sorted(a['hours'])}")
fc.close()