"""Classifiers: the vocabulary every dimension speaks."""

from qiniu_logs.classify import ext_class, referer_class, ua_class

DOMAINS = frozenset({"blog.yahui.wang", "static.yahui.wang"})


class TestExtClass:
    def test_static_extensions(self):
        assert ext_class("/fonts/a.woff2") == "font"
        assert ext_class("/fonts/a.WOFF2") == "font"  # case-insensitive
        assert ext_class("/fonts/a.ttf") == "font"
        assert ext_class("/s/style.css") == "css"
        assert ext_class("/s/app.js") == "js"
        assert ext_class("/s/app.mjs") == "js"
        assert ext_class("/img/hero.webp") == "img"
        assert ext_class("/img/favicon.ico") == "img"

    def test_doc_extensions(self):
        assert ext_class("/") == "doc"
        assert ext_class("") == "doc"
        assert ext_class("/post/1") == "doc"  # extensionless -> doc heuristic
        assert ext_class("/about.html") == "doc"
        assert ext_class("/a.php") == "doc"

    def test_other_and_edges(self):
        assert ext_class("/media/video.mp4") == "other"
        assert ext_class("/media/app.min.js") == "js"  # last dot wins
        assert ext_class("/.htaccess") == "doc"  # dot>0 guard (hidden file)
        assert ext_class("/.well-known/security.txt") == "other"  # dot>0, unmapped ext


class TestRefererClass:
    def test_empty(self):
        assert referer_class("", DOMAINS) == "none"
        assert referer_class("-", DOMAINS) == "none"
        assert referer_class(None, DOMAINS) == "none"

    def test_internal_incl_cross_domain(self):
        assert referer_class("https://blog.yahui.wang/post/1", DOMAINS) == "internal"
        # font served from static.* but referenced by a monitored domain:
        # cross-domain sub-resource, not hotlinking
        assert referer_class("https://static.yahui.wang/", DOMAINS) == "internal"

    def test_external(self):
        assert referer_class("https://evil.com/x", DOMAINS) == "external"
        assert referer_class("not a url", DOMAINS) == "external"

    def test_case_insensitive_host(self):
        assert referer_class("https://BLOG.YAHUI.WANG/", DOMAINS) == "internal"


class TestUaClass:
    def test_empty(self):
        assert ua_class("") == "empty"
        assert ua_class("-") == "empty"

    def test_bots(self):
        assert ua_class(
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
        ) == "bot"
        assert ua_class("facebookexternalhit/1.1") == "bot"
        # bot must win over browser (first-match order matters)
        assert ua_class("Mozilla/5.0 (compatible; SemrushBot/7~bl)") == "bot"

    def test_scrapers(self):
        assert ua_class("curl/8.4.0") == "scraper"
        assert ua_class("python-requests/2.31.0") == "scraper"
        assert ua_class("Go-http-client/1.1") == "scraper"
        assert ua_class("node-fetch/1.0") == "scraper"

    def test_browser(self):
        assert ua_class(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
        ) == "browser"

    def test_other(self):
        assert ua_class("Q-uc-client") == "other"
        assert ua_class("SomeCustomApp/1.2.3") == "other"