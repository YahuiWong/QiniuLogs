"""Qiniu API signing — QBox (fusion.qiniuapi.com) and Qiniu (api.qiniu.com).

Mirrors qiniu/python-sdk ``qiniu/auth.py`` (verified byte-for-byte against
``Auth.token_of_request`` / ``QiniuMacAuth.token_of_request``):

QBox auth (fusion.qiniuapi.com — log download, usage stats, cache mgmt)::

    data  = "{path}[?{query}]\n"
    # body joins the signature ONLY when Content-Type is
    # application/x-www-form-urlencoded; JSON bodies are NOT signed.

Qiniu auth (api.qiniu.com — domain management / domain config / certs)::

    data  = "{method} {path}[?{query}]\nHost: {host}"
    data += "\nContent-Type: {ct}"            # when a body is sent
    data += "\nX-Qiniu-Date: {stamp}"         # when that header is sent
    data += "\n\n"
    data += body                              # unless octet-stream

Both: ``token = urlsafe_base64(HMAC-SHA1(data, sk))``,
header ``Authorization: "QBox {ak}:{token}"`` / ``"Qiniu {ak}:{token}"``.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
from datetime import datetime, timezone
from urllib.parse import urlparse

FORM_CT = "application/x-www-form-urlencoded"


def _urlsafe_b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def _sign(sk: str, data: str) -> str:
    return _urlsafe_b64(hmac.new(sk.encode(), data.encode(), hashlib.sha1).digest())


def utc_stamp(now: datetime | None = None) -> str:
    """X-Qiniu-Date value: UTC ``YYYYMMDDTHHMMSSZ`` (server skew must be <=30s)."""
    return (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")


def qbox_token(
    ak: str,
    sk: str,
    url: str,
    body: str | bytes | None = None,
    content_type: str | None = None,
) -> str:
    """``AK:sign`` for QBox auth. JSON bodies do NOT participate in the sign."""
    parsed = urlparse(url)
    data = parsed.path
    if parsed.query:
        data += "?" + parsed.query
    data += "\n"
    if body and content_type == FORM_CT:
        data += body.decode() if isinstance(body, bytes) else body
    return f"{ak}:{_sign(sk, data)}"


def qiniu_token(
    ak: str,
    sk: str,
    method: str,
    url: str,
    body: str | bytes | None = None,
    content_type: str | None = None,
    x_qiniu_date: str | None = None,
    host: str | None = None,
) -> str:
    """``AK:sign`` for Qiniu auth (signs method, host, content-type, date, body)."""
    parsed = urlparse(url)
    host = host or parsed.netloc
    path_with_query = parsed.path
    if parsed.query:
        path_with_query += "?" + parsed.query
    data = f"{method} {path_with_query}\nHost: {host}"
    if content_type:
        data += f"\nContent-Type: {content_type}"
    if x_qiniu_date:
        data += f"\nX-Qiniu-Date: {x_qiniu_date}"
    data += "\n\n"
    if body and content_type and content_type != "application/octet-stream":
        data += body.decode() if isinstance(body, bytes) else body
    return f"{ak}:{_sign(sk, data)}"