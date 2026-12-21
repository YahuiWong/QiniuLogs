"""Keyless full-pipeline rehearsal: realistic synthetic day → scan → evidence.

    uv run python tools/rehearse.py [--day 2026-12-18] [--out out/scan-<day>-rehearsal.json]

Asset paths mirror the LIVE sites (crawled 2026-12-19 from the real homepages):

- blog/www.yahui.wang   Hexo (NexT theme): /css/main.css, /js/*.js,
                        /lib/font-awesome/** (fonts confirmed 200 via CDN),
                        /favicon.png, images served from static.yahui.wang
- docs.yahui.wang       VuePress: /assets/js/<n>.<hash>.js chunks + /assets/css/*.css
- admin-web.yahui.wang  Vite SPA: /assets/index-<hash>.css|js
- badp-web-h5.yahui.wang Vue CLI SPA: /static/index.<hash>.css, /static/js/chunk-vendors...
- static.yahui.wang     image bucket (/blog/*.jpg); root 403 (openresty)
- plant / storage-assets  object-storage domains (root 404 Qiniu JSON error)
- yahui.wang (apex)     NO CNAME → Traefik default cert → models a domain
                        with no CDN logs (empty file list)

Planted archetypes (TEST-NET documentation ranges, so they can't collide with
the random user IPs) exercise every dimension AND the scoring guards — see
the scorecard printed at the end, which checks each planted IP's expected
verdict against what the pipeline actually produced.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import random
from datetime import datetime
from pathlib import Path

from qiniu_logs.analyze import scan_day
from qiniu_logs.cli import finalize_report
from qiniu_logs.dimensions import AnalysisConfig
from qiniu_logs.evidence import find_row, raw_scan, render_chain

DOMAINS = [
    "storage-assets.yahui.wang", "plant.yahui.wang", "www.yahui.wang", "yahui.wang",
    "badp-web-h5.yahui.wang", "admin-web.yahui.wang", "docs.yahui.wang",
    "static.yahui.wang", "blog.yahui.wang",
]

# -- asset paths (discovered from the live sites) ------------------------------
FONT_WOFF2 = "/lib/font-awesome/fonts/fontawesome-webfont.woff2"
FONT_TTF = "/lib/font-awesome/fonts/fontawesome-webfont.ttf"
BLOG_CSS = ["/css/main.css"]
BLOG_JS = [
    "/js/next-boot.js", "/js/motion.js", "/js/utils.js", "/js/local-search.js",
    "/js/schemes/muse.js", "/lib/anime.min.js", "/lib/velocity/velocity.min.js",
    "/lib/velocity/velocity.ui.min.js", "/lib/font-awesome/css/font-awesome.min.css",
]
BLOG_DOCS = ["/", "/page/2", "/archives/2026", "/post/ai-vibe-coding",
             "/tags/hexo", "/about", "/friends"]
STATIC_IMGS = [f"/blog/ai-vibe-coding-20262101518{i}.jpg" for i in range(1, 9)]
DOC_JS = [
    "/assets/js/1.6c2067bd.js", "/assets/js/2.a75fbcfd.js",
    "/assets/js/10.5383b488.js", "/assets/js/11.da0220cd.js",
    "/assets/js/12.86ce0c2a.js", "/assets/js/13.c81d3cb5.js",
]
DOC_CSS = ["/assets/css/0.styles.0516f43e.css"]
DOC_PAGES = ["/", "/guide/", "/deploy/", "/api/", "/zh/guide/", "/changelog/"]
ADMIN_PAGES = ["/", "/login", "/dashboard"]
ADMIN_ASSETS = ["/assets/index-dc4f267c.css", "/assets/index-f2afd46e.js"]
BADP_PAGES = ["/", "/home", "/list"]
BADP_ASSETS = [
    "/static/index.2da1efab.css", "/static/js/chunk-vendors.bfea4782.js",
    "/static/js/index.6d898c24.js",
]
PLANT_DOCS = [f"/images/plant-{i}.jpg" for i in range(1, 7)] + ["/catalog.json"]
STORAGE_DOCS = [f"/assets/render-{i}.png" for i in range(1, 8)] + ["/files/spec.pdf"]

# -- user agents ----------------------------------------------------------------
CHROME = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36")
FIREFOX = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 "
           "Firefox/121.0")
SAFARI = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1")
EDGE = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0")
USER_UAS = [CHROME, FIREFOX, SAFARI, EDGE]
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
BINGBOT = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
CURL = "curl/8.4.0"
PYREQUESTS = "python-requests/2.31.0"

HOUR_W = [1, 1, 1, 1, 1, 2, 3, 5, 7, 8, 8, 8, 7, 7, 7, 7, 6, 6, 5, 4, 3, 3, 2, 1]

#: planted IP → (description, expected verdict "★"/"—")
LEGEND = {
    "203.0.113.66": ("blog font hotlinker (curl/pyreq, hour-3 burst, no ref)", "★"),
    "198.51.100.23": ("font hotlinker, BROWSER UA + external referer", "★"),
    "192.0.2.41": ("docs /assets/js prober (404-heavy, pyrequests)", "★"),
    "203.0.113.9": ("static 403 hammer (already blacklisted, still hitting)", "★"),
    "198.51.100.77": ("admin-web css/js hammer (burst, no ref, curl)", "★"),
    "45.33.32.15": ("Googlebot on docs (bot UA but doc-heavy)", "—"),
    "198.18.44.9": ("asset-heavy real user (doc-first, internal ref)", "—"),
    "192.0.2.99": ("privacy-referer user (no ref, doc-first, browser)", "—"),
}


class Gen:
    def __init__(self, day: str, seed: int = 42):
        self.rng = random.Random(seed)
        self.prefix = datetime.strptime(day, "%Y-%m-%d").strftime("%d/%b/%Y")
        self.out: dict[str, list[str]] = {d: [] for d in DOMAINS}

    def line(self, ip, host, path, *, status=200, size=100, hour=8, minute=0,
             ref="-", ua=CHROME):
        self.out[host].append(
            f"{ip} MISS 1 [{self.prefix}:{hour:02d}:{minute:02d}:07 +0800] "
            f'"GET https://{host}{path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'
        )

    def hour(self):
        return self.rng.choices(range(24), weights=HOUR_W)[0]

    def asset(self, ip, host, path, page_host, page, *, size=None, ua=CHROME,
              ref=None, status=None):
        """One asset request a browser makes right after a page view."""
        rng = self.rng
        if status is None:
            status, size = (304, rng.randint(120, 200)) if rng.random() < 0.25 \
                else (200, size or rng.randint(4_000, 60_000))
        self.line(ip, host, path, status=status, size=size, hour=self.hour(),
                  minute=rng.randint(0, 59),
                  ref=ref if ref is not None else f"https://{page_host}{page}", ua=ua)


def _blog_like(g: Gen, host: str, n_users: int, first_octet: int, with_static: bool):
    """Normal browser traffic for a Hexo site (+ its image bucket)."""
    rng = g.rng
    for u in range(n_users):
        ip = f"{first_octet}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for page in rng.sample(BLOG_DOCS, rng.randint(2, 5)):
            g.line(ip, host, page, size=rng.randint(20_000, 60_000),
                   hour=g.hour(), minute=rng.randint(0, 59))  # direct nav: no ref
            g.asset(ip, host, BLOG_CSS[0], host, page, size=31_000)
            if rng.random() < 0.6:
                g.asset(ip, host, rng.choice(BLOG_JS), host, page)
            if rng.random() < 0.75:
                g.asset(ip, host, FONT_WOFF2, host, page, size=80_000)
                if rng.random() < 0.2:
                    g.asset(ip, host, FONT_TTF, host, page, size=140_000)
            if with_static:
                for img in rng.sample(STATIC_IMGS, rng.randint(1, 3)):
                    g.asset(ip, "static.yahui.wang", img, host, page,
                            size=rng.randint(100_000, 400_000))


def generate(day: str) -> dict[str, list[str]]:
    g = Gen(day)
    rng = g.rng

    # ── blog.yahui.wang: main traffic + the planted cast ────────────────────
    _blog_like(g, "blog.yahui.wang", 60, 114, with_static=True)
    # Googlebot/Bingbot crawl (doc-heavy → bot_ua only, never flagged)
    for _ in range(60):
        g.line("45.33.32.15", "blog.yahui.wang", rng.choice(BLOG_DOCS),
               size=rng.randint(20_000, 50_000), hour=rng.randint(1, 6),
               minute=rng.randint(0, 59), ua=GOOGLEBOT)
    for _ in range(30):
        g.line("45.33.32.15", "blog.yahui.wang", rng.choice(BLOG_JS + [FONT_WOFF2]),
               size=30_000, hour=rng.randint(8, 20), minute=rng.randint(0, 59),
               ref="https://blog.yahui.wang/", ua=GOOGLEBOT)
    # ★ 203.0.113.66 — font hotlinker: 100 hits in hour 3, single path,
    #   scraper UAs, no referer (D1+D2+D3+D5+D6+D7 = 95)
    for i in range(120):
        hour = 3 if i < 100 else rng.randint(8, 15)
        g.line("203.0.113.66", "blog.yahui.wang", FONT_WOFF2, size=80_000,
               hour=hour, minute=rng.randint(0, 59),
               ua=CURL if i % 3 else PYREQUESTS)
    # ★ 198.51.100.23 — hotlink site: browser UA, EXTERNAL referer, two font
    #   paths (D1+D2+D4 = 65; fails F5 on purpose — matrix-vs-funnel story)
    for i in range(80):
        path = FONT_WOFF2 if i % 5 else FONT_TTF
        g.line("198.51.100.23", "blog.yahui.wang", path, size=80_000,
               hour=rng.randint(9, 17), minute=rng.randint(0, 59),
               ref="https://fontcdn-hotlink-portal.example/page", ua=CHROME)
    # — 198.18.44.9 — asset-heavy REAL user: docs first (hour 7-8), then 55
    #   fonts with internal refs (score 0; the warm-cache guard demo)
    for i in range(6):
        g.line("198.18.44.9", "blog.yahui.wang", rng.choice(BLOG_DOCS),
               size=30_000, hour=rng.randint(7, 8), minute=rng.randint(0, 59))
    for i in range(55):
        g.line("198.18.44.9", "blog.yahui.wang", FONT_WOFF2, size=80_000,
               hour=rng.randint(9, 16), minute=rng.randint(0, 59),
               ref="https://blog.yahui.wang/")
    # — 192.0.2.99 — privacy-referer user: NO referer anywhere, but docs
    #   FIRST (hour 8-9) then 50 fonts → only D3 fires (15, not flagged)
    for i in range(6):
        g.line("192.0.2.99", "blog.yahui.wang", rng.choice(BLOG_DOCS),
               size=30_000, hour=rng.randint(8, 9), minute=rng.randint(0, 59))
    for i in range(50):
        g.line("192.0.2.99", "blog.yahui.wang", FONT_WOFF2, size=80_000,
               hour=rng.randint(10, 18), minute=rng.randint(0, 59))

    # ── www.yahui.wang: same site, alias traffic + hotlinker spillover ──────
    _blog_like(g, "www.yahui.wang", 25, 115, with_static=True)
    for i in range(30):
        g.line("198.51.100.23", "www.yahui.wang", FONT_WOFF2, size=80_000,
               hour=rng.randint(9, 17), minute=rng.randint(0, 59),
               ref="https://fontcdn-hotlink-portal.example/page", ua=CHROME)

    # ── static.yahui.wang: images + ★ 203.0.113.9 403 hammer ────────────────
    for i in range(70):
        path = STATIC_IMGS[0] if i < 60 else rng.choice(STATIC_IMGS[1:])
        g.line("203.0.113.9", "static.yahui.wang", path, status=403, size=150,
               hour=rng.randint(1, 6), minute=rng.randint(0, 59), ua=CURL)

    # ── docs.yahui.wang: VuePress chunks + prober + Googlebot ───────────────
    for u in range(15):
        ip = f"116.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for page in rng.sample(DOC_PAGES, rng.randint(2, 4)):
            g.line(ip, "docs.yahui.wang", page, size=rng.randint(15_000, 40_000),
                   hour=g.hour(), minute=rng.randint(0, 59))
            for js in rng.sample(DOC_JS, rng.randint(2, 5)):
                g.asset(ip, "docs.yahui.wang", js, "docs.yahui.wang", page)
            if rng.random() < 0.5:
                g.asset(ip, "docs.yahui.wang", DOC_CSS[0], "docs.yahui.wang", page,
                        size=9_000)
    for _ in range(120):  # Googlebot: doc-heavy, chunks later in the day
        g.line("45.33.32.15", "docs.yahui.wang", rng.choice(DOC_PAGES),
               size=rng.randint(15_000, 40_000), hour=rng.randint(10, 16),
               minute=rng.randint(0, 59), ua=GOOGLEBOT)
    for _ in range(30):
        g.line("45.33.32.15", "docs.yahui.wang", rng.choice(DOC_JS), size=30_000,
               hour=rng.randint(11, 16), minute=rng.randint(0, 59),
               ref="https://docs.yahui.wang/guide/", ua=GOOGLEBOT)
    for _ in range(35):  # Bingbot: pages only
        g.line("45.33.32.16", "docs.yahui.wang", rng.choice(DOC_PAGES),
               size=rng.randint(15_000, 40_000), hour=rng.randint(2, 7),
               minute=rng.randint(0, 59), ua=BINGBOT)
    # ★ 192.0.2.41 — prober: 60 random /assets/js paths, 404-heavy (D8)
    for i in range(60):
        if i < 6:
            path, status = rng.choice(DOC_JS), 200
        else:
            path = f"/assets/js/{rng.randint(100, 999)}.{rng.choice(['0bad', 'f00d', 'c0de'])}.js"
            status = 404
        g.line("192.0.2.41", "docs.yahui.wang", path, status=status,
               size=150 if status == 404 else 30_000,
               hour=rng.randint(0, 23), minute=rng.randint(0, 59), ua=PYREQUESTS)

    # ── admin-web: SPA users + ★ 198.51.100.77 hammer ───────────────────────
    for u in range(10):
        ip = f"117.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for page in rng.sample(ADMIN_PAGES, rng.randint(1, 3)):
            g.line(ip, "admin-web.yahui.wang", page, size=rng.randint(2_000, 5_000),
                   hour=g.hour(), minute=rng.randint(0, 59))
            for a in ADMIN_ASSETS:
                g.asset(ip, "admin-web.yahui.wang", a, "admin-web.yahui.wang", page)
    for i in range(65):  # ★ burst at hour 3, one dominant js path (D1..D7)
        hour = 3 if i < 55 else rng.randint(4, 13)
        path = ADMIN_ASSETS[1] if i < 55 else ADMIN_ASSETS[0]
        g.line("198.51.100.77", "admin-web.yahui.wang", path, size=250_000,
               hour=hour, minute=rng.randint(0, 59), ua=CURL)

    # ── badp-web-h5: quiet SPA ───────────────────────────────────────────────
    for u in range(8):
        ip = f"118.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for page in rng.sample(BADP_PAGES, rng.randint(1, 2)):
            g.line(ip, "badp-web-h5.yahui.wang", page, size=900,
                   hour=g.hour(), minute=rng.randint(0, 59))
            for a in BADP_ASSETS:
                g.asset(ip, "badp-web-h5.yahui.wang", a, "badp-web-h5.yahui.wang",
                        page, size=rng.randint(50_000, 300_000))

    # ── plant / storage-assets: object documents ─────────────────────────────
    for u in range(6):
        ip = f"119.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for doc in rng.sample(PLANT_DOCS, rng.randint(2, 5)):
            g.line(ip, "plant.yahui.wang", doc, size=rng.randint(50_000, 500_000),
                   hour=g.hour(), minute=rng.randint(0, 59),
                   ref="https://www.yahui.wang/")
    for u in range(10):
        ip = f"120.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
        for doc in rng.sample(STORAGE_DOCS, rng.randint(2, 5)):
            g.line(ip, "storage-assets.yahui.wang", doc,
                   size=rng.randint(50_000, 800_000), hour=g.hour(),
                   minute=rng.randint(0, 59),
                   ref="https://www.yahui.wang/" if rng.random() < 0.5 else "-")

    return g.out


def _gz(lines: list[str]) -> bytes:
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb") as f:
        f.write(("\n".join(lines) + "\n").encode())
    return buf.getvalue()


def _chunks(lines: list[str], n: int = 3) -> list[list[str]]:
    k = max(1, (len(lines) + n - 1) // n)
    return [lines[i:i + k] for i in range(0, len(lines), k)]


class RehearsalFusion:
    """Duck-typed FusionClient over in-memory gz payloads (3 files/domain)."""

    def __init__(self, payloads: dict[str, list[bytes]]):
        self._payloads = payloads

    @staticmethod
    def _url(domain: str, i: int) -> str:
        return f"https://fake.example/{domain}/part-{i}.gz"

    def list_logs(self, day: str, domains: list[str]) -> dict:
        out = {}
        for d in domains:
            out[d] = [
                {"name": f"v2/{d}/{day}-part-{i:02d}.gz", "size": len(p),
                 "url": self._url(d, i), "md5": "x", "mtime": 0, "domain": d}
                for i, p in enumerate(self._payloads.get(d, []))
            ]
        return out

    def stream_lines(self, url: str):
        for d, payloads in self._payloads.items():
            for i, p in enumerate(payloads):
                if url == self._url(d, i):
                    return iter(gzip.decompress(p).decode().splitlines())
        return iter(())

    def close(self) -> None:
        pass


def _scorecard(report: dict) -> None:
    print("\nplanted-IP scorecard (expectation vs pipeline output):")
    all_ok = True
    for ip, (desc, expect) in LEGEND.items():
        found = find_row(report, ip)
        if found is None:
            got, detail = "—", "not in report"
        else:
            dom, row = found
            starred = any(r["ip"] == ip
                          for r in report["domains"][dom].get("flagged_ips", []))
            got = "★" if starred else "—"
            flags = "+".join(row["flags"]) or "—"
            detail = f"score={row['score']:<3} gate={row['gate_total']:<4} [{flags}]"
        ok = got == expect
        all_ok &= ok
        print(f"  {ip:<15} {desc:<52} expect {expect}  got {got}  "
              f"{'✓' if ok else '✗'}  {detail}")
    print(f"  scorecard: {'ALL MATCH' if all_ok else 'MISMATCH!'}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--day", default="2026-12-18")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    day = args.day
    out_path = Path(args.out) if args.out else Path(f"out/scan-{day}-rehearsal.json")

    per_domain = generate(day)
    payloads = {d: [_gz(c) for c in _chunks(lines)]
                for d, lines in per_domain.items() if lines}
    total_lines = sum(len(v) for v in per_domain.values())
    print(f"generated {total_lines} lines across "
          f"{sum(1 for v in per_domain.values() if v)} domains "
          f"(apex yahui.wang models the no-CDN empty case)")

    fusion = RehearsalFusion(payloads)
    cfg = AnalysisConfig(threshold=50, min_score=40)
    report = scan_day(fusion, day, DOMAINS, cfg, progress=lambda m: None)
    finalize_report(report, cfg, DOMAINS, None)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(f"report -> {out_path}")

    t = report["totals"]
    print(f"totals: ips={t['ips']} requests={t['requests']} gate={t['gate_requests']} "
          f"bytes={t['bytes']} flagged={t['flagged']}")
    for dom, d in report["domains"].items():
        f2 = next(s for s in d["funnel"]["stages"] if s["id"] == "F2")
        print(f"  {dom:<28} files={d['file_count']:<2} lines={d['line_count']:<6} "
              f"ips={d['ip_count']:<5} F2={f2['ips']:<3} ★={len(d['flagged_ips'])}")

    _scorecard(report)

    # hero demo: full chain INCLUDING the raw-proof section, for the planted
    # font hotlinker (same raw_scan the CLI uses; files come from the fake fusion)
    blog_files = fusion.list_logs(day, ["blog.yahui.wang"])["blog.yahui.wang"]
    raw = raw_scan(blog_files, fusion.stream_lines, "203.0.113.66",
                   frozenset(d.lower() for d in DOMAINS))
    row = next(r for r in report["domains"]["blog.yahui.wang"]["flagged_ips"]
               if r["ip"] == "203.0.113.66")
    print()
    print(render_chain(report, "blog.yahui.wang", row, report["config"], raw=raw))


if __name__ == "__main__":
    main()