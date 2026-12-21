"""Request classifiers — the vocabulary every dimension speaks.

- ``ext_class``: URL path -> font / css / js / img / doc / other
- ``referer_class``: referer -> none / internal (one of our domains) / external
- ``ua_class``: user-agent -> empty / bot / scraper / browser / other

Design notes:
- Extensionless paths count as ``doc`` (SSR / clean URLs are documents);
  this is a deliberate heuristic for the html-first dimension.
- Referer "internal" = hostname is one of the monitored domains, so a font
  loaded by ``blog.yahui.wang`` from ``static.yahui.wang`` still counts as
  internal (cross-domain sub-resource, not hotlinking).
- UA order: empty -> bot -> scraper -> browser -> other (first match wins).
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

FONT_EXTS = frozenset({".woff", ".woff2", ".ttf", ".otf", ".eot"})
CSS_EXTS = frozenset({".css"})
JS_EXTS = frozenset({".js", ".mjs"})
IMG_EXTS = frozenset({
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".avif", ".svg", ".ico",
    ".bmp", ".tif", ".tiff",
})
DOC_EXTS = frozenset({
    ".html", ".htm", ".shtml", ".php", ".asp", ".aspx", ".jsp", ".jspx",
    ".action",
})

EXT_CLASSES = {
    **{e: "font" for e in FONT_EXTS},
    **{e: "css" for e in CSS_EXTS},
    **{e: "js" for e in JS_EXTS},
    **{e: "img" for e in IMG_EXTS},
    **{e: "doc" for e in DOC_EXTS},
}

#: The canonical "static asset" classes (profile tracks referer stats for these).
CANONICAL_STATIC = ("font", "css", "js", "img")
#: Default gate classes: requests of these count toward the volume threshold.
DEFAULT_GATE_CLASSES = ("font", "css", "js", "img")

EMPTY_UA = ("", "-")

_BOT_RE = re.compile(
    r"bot|crawl|spider|slurp|searchconsole|facebookexternalhit|twitterbot|"
    r"telegrambot|discordbot|whatsapp|semrush|ahrefs|mj12|dotbot|petalbot|"
    r"yandex|bingpreview|libwww|bytespider|grocc|adsbot|mediapartners",
    re.IGNORECASE,
)
_SCRAPER_RE = re.compile(
    r"curl/|wget|python-requests|python-httpx|python-urllib|http\.py|"
    r"go-http-client|okhttp|scrapy|httpie|node-fetch|undici|axios|"
    r"mechanize|postman|insomnia|apache-httpclient|guzzle|symfony/http-client|"
    r"restsharp|perlclient|winhttp|fetch/|dart:|deno/",
    re.IGNORECASE,
)
_BROWSER_RE = re.compile(
    r"mozilla|chrome|safari|firefox|edg/[e0-9]|opera|crios|fxios",
    re.IGNORECASE,
)


def ext_class(path: str) -> str:
    """Classify a URL path (query already stripped) into font/css/js/img/doc/other."""
    p = path.lower()
    if p in ("", "/"):
        return "doc"
    segment = p.rsplit("/", 1)[-1]
    dot = segment.rfind(".")
    if dot > 0:  # a real extension (dot>0 skips hidden-file paths like /.well-known)
        return EXT_CLASSES.get(segment[dot:], "other")
    return "doc"  # extensionless -> document-ish


def referer_class(referer: str, domains: frozenset[str] | set[str]) -> str:
    """none / internal / external for one referer value.

    ``domains`` is the set of monitored hostnames (lowercase). ""/"-" -> none;
    unparseable or foreign host -> external.
    """
    r = (referer or "").strip()
    if r in EMPTY_UA:  # "-" and "" both mean "no referer"
        return "none"
    try:
        host = (urlparse(r).hostname or "").lower()
    except ValueError:
        host = ""
    if host and host in domains:
        return "internal"
    return "external"


def ua_class(user_agent: str) -> str:
    """empty / bot / scraper / browser / other."""
    ua = (user_agent or "").strip()
    if ua in EMPTY_UA:
        return "empty"
    if _BOT_RE.search(ua):
        return "bot"
    if _SCRAPER_RE.search(ua):
        return "scraper"
    if _BROWSER_RE.search(ua):
        return "browser"
    return "other"