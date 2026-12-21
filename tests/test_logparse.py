"""Parser tests — the doc example line comes verbatim from the qiniu docs."""

from qiniu_logs.logparse import parse_line

DOC_LINE = (
    '148.153.188.135 UNKNOWN 1 [13/Feb/2026:12:09:15 +0800] '
    '"GET https://test.example.com/qiniu_do_not_delete.gif HTTP/1.1" '
    '403 345 "-" "Q-uc-client"'
)


def test_doc_example():
    e = parse_line(DOC_LINE)
    assert e is not None
    assert e.ip == "148.153.188.135"
    assert e.hit_miss == "UNKNOWN"
    assert e.response_time_ms == 1
    assert e.time_local == "13/Feb/2026:12:09:15 +0800"
    assert e.method == "GET"
    assert e.url == "https://test.example.com/qiniu_do_not_delete.gif"
    assert e.protocol == "HTTP/1.1"
    assert e.status == 403
    assert e.size == 345
    assert e.referer == "-"
    assert e.user_agent == "Q-uc-client"
    assert e.path == "/qiniu_do_not_delete.gif"


def test_user_agent_with_spaces_and_parens():
    line = (
        '1.2.3.4 HIT 5 [20/Dec/2026:01:02:03 +0800] '
        '"GET https://blog.yahui.wang/fonts/x.woff2 HTTP/1.1" 200 91234 "-" '
        '"Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) '
        'AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"'
    )
    e = parse_line(line)
    assert e is not None
    assert e.user_agent.startswith("Mozilla/5.0 (iPhone;")
    assert e.user_agent.endswith("Safari/604.1")
    assert e.path == "/fonts/x.woff2"


def test_url_with_query_stripped_from_path():
    line = (
        '9.9.9.9 MISS 7 [20/Dec/2026:03:04:05 +0800] '
        '"GET https://d.example.com/a.woff?v=123 HTTP/1.1" 200 10 "-" "curl/8.0"'
    )
    e = parse_line(line)
    assert e is not None
    assert e.path == "/a.woff"
    assert e.url.endswith("?v=123")


def test_lenient_missing_user_agent():
    line = (
        '5.6.7.8 HIT 2 [20/Dec/2026:05:06:07 +0800] '
        '"GET https://d.example.com/b.ttf HTTP/1.1" 200 55 "-"'
    )
    e = parse_line(line)
    assert e is not None
    assert e.ip == "5.6.7.8"
    assert e.url == "https://d.example.com/b.ttf"
    assert e.status == 200
    assert e.size == 55
    assert e.user_agent == ""


def test_garbage_returns_none():
    assert parse_line("hello world foo") is None
    assert parse_line("") is None