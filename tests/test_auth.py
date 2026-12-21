"""Signing vectors — expected values computed independently (inline HMAC-SHA1)
and cross-checked live against qiniu/python-sdk's own token_of_request output."""

from qiniu_logs.auth import qbox_token, qiniu_token

AK, SK = "AKTEST", "SKTEST"
LIST_URL = "https://fusion.qiniuapi.com/v2/tune/log/list"


def test_qbox_token_vector():
    assert qbox_token(AK, SK, LIST_URL) == "AKTEST:XfYPpKGWKnXuVFcxWn3JwB0eF-I="


def test_qbox_token_with_query_vector():
    url = "https://fusion.qiniuapi.com/sslcert?marker=&limit=10"
    assert qbox_token(AK, SK, url) == "AKTEST:pvAFtyrk4Q5oMQAcLWiti30x5f4="


def test_qbox_json_body_not_signed():
    a = qbox_token(AK, SK, LIST_URL)
    b = qbox_token(AK, SK, LIST_URL, body='{"day":"2026-12-18"}',
                   content_type="application/json")
    assert a == b


def test_qbox_form_body_signed():
    a = qbox_token(AK, SK, LIST_URL)
    b = qbox_token(AK, SK, LIST_URL, body="a=1",
                   content_type="application/x-www-form-urlencoded")
    assert a != b


def test_qiniu_get_vector():
    url = "https://api.qiniu.com/domain/example.com/ipacl"
    assert qiniu_token(AK, SK, "GET", url) == "AKTEST:RI7h2dwyYt-RFFArUHTqFwJmNrA="


def test_qiniu_put_vector():
    url = "https://api.qiniu.com/domain/example.com/ipacl"
    assert qiniu_token(
        AK, SK, "PUT", url,
        body='{"ipACLType":"black","ipACLValues":["1.2.3.4"]}',
        content_type="application/json",
        x_qiniu_date="20260219T000000Z",
    ) == "AKTEST:u1lu82tB4jMP1qCHQ3SN-wcNbtk="