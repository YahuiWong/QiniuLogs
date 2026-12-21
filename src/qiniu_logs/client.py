"""HTTP clients.

- :class:`FusionClient` — ``fusion.qiniuapi.com`` (QBox auth): log list +
  streaming download of the pre-signed ``.gz`` log files.
- :class:`DomainClient` — ``api.qiniu.com``: domain IP ACL — **read via the
  domain-detail response** (``GET /domain/{d}`` → ``ipACL`` block; there is no
  dedicated GET ipacl route), write via ``PUT /domain/{d}/ipacl`` (full overwrite).
"""

from __future__ import annotations

import json
import zlib
from typing import Any, Iterator

import httpx

from .auth import qbox_token, qiniu_token, utc_stamp

FUSION_BASE = "https://fusion.qiniuapi.com"
API_BASE = "https://api.qiniu.com"


class QiniuAPIError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


def _check(resp: httpx.Response, what: str) -> Any:
    """Raise on HTTP error, then on the fusion ``code`` wrapper (if present).

    ``api.qiniu.com`` GET responses have no ``code`` wrapper — handled.
    """
    if resp.status_code != 200:
        raise QiniuAPIError(
            f"{what}: HTTP {resp.status_code} {resp.text[:300]}",
            resp.status_code,
            resp.text,
        )
    try:
        data = resp.json()
    except json.JSONDecodeError as exc:
        raise QiniuAPIError(
            f"{what}: non-JSON response: {resp.text[:200]}", resp.status_code, resp.text
        ) from exc
    if isinstance(data, dict) and "code" in data and data["code"] != 200:
        raise QiniuAPIError(
            f"{what}: code={data['code']} error={data.get('error')!r}",
            resp.status_code,
            resp.text,
        )
    return data


class FusionClient:
    """fusion.qiniuapi.com — QBox auth: log listing + log download."""

    def __init__(
        self,
        ak: str,
        sk: str,
        client: httpx.Client | None = None,
        timeout: float = 120.0,
    ):
        self._ak, self._sk = ak, sk
        self._client = client or httpx.Client(timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def list_logs(self, day: str, domains: list[str]) -> dict[str, list[dict[str, Any]]]:
        """POST /v2/tune/log/list -> ``{domain: [{name,size,mtime,url,md5,domain}]}``.

        ``day`` is ``YYYY-MM-DD`` (single day, 30-day retention, ~6h delay);
        ``domains`` is a semicolon-joined **string** (an array gives 400).
        """
        url = FUSION_BASE + "/v2/tune/log/list"
        body = json.dumps({"day": day, "domains": ";".join(domains)}, separators=(",", ":"))
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"QBox {qbox_token(self._ak, self._sk, url)}",
        }
        resp = self._client.post(url, content=body.encode(), headers=headers)
        data = _check(resp, "log/list")
        return (data or {}).get("data") or {}

    def stream_lines(self, log_url: str) -> Iterator[str]:
        """Stream-download one ``.gz`` log file and yield decoded lines.

        Incremental gzip decompression — a 128 MB shard never lands in memory
        whole. The download URL carries its own ``e=``/``token=`` signature,
        so no auth header is needed (but it expires — download promptly).
        """
        with self._client.stream("GET", log_url) as resp:
            if resp.status_code != 200:
                raise QiniuAPIError(
                    f"log download {log_url[:80]}...: HTTP {resp.status_code}",
                    resp.status_code,
                )
            dec = zlib.decompressobj(zlib.MAX_WBITS | 16)
            pending = b""
            for chunk in resp.iter_bytes(65536):
                pending += dec.decompress(chunk)
                *lines, pending = pending.split(b"\n")
                for line in lines:
                    yield line.decode("utf-8", errors="replace")
            pending += dec.flush()
            if pending.strip():
                yield pending.decode("utf-8", errors="replace")


class DomainClient:
    """api.qiniu.com — Qiniu auth: domain IP ACL management."""

    def __init__(
        self,
        ak: str,
        sk: str,
        client: httpx.Client | None = None,
        timeout: float = 30.0,
    ):
        self._ak, self._sk = ak, sk
        self._client = client or httpx.Client(timeout=timeout)

    def close(self) -> None:
        self._client.close()

    def _headers(self, method: str, url: str, body: str | None = None,
                 content_type: str | None = None) -> dict[str, str]:
        stamp = utc_stamp()
        token = qiniu_token(
            self._ak, self._sk, method, url,
            body=body, content_type=content_type, x_qiniu_date=stamp,
        )
        headers = {"Authorization": f"Qiniu {token}", "X-Qiniu-Date": stamp}
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def get_ipacl(self, domain: str) -> Any:
        """Current blacklist/whitelist — read from the DOMAIN DETAIL response.

        Live-verified 2026-12-19: there is no dedicated ``GET /domain/{d}/ipacl``
        route — it 404s (Go-router plaintext) *even when the domain HAS a
        blacklist*. The values ride on ``GET /domain/{d}`` as ``ipACL`` =
        ``{"ipACLType": "black", "ipACLValues": [...]}``. Returns that block when
        present, else the whole detail dict (``extract_acl_values`` copes).
        """
        url = f"{API_BASE}/domain/{domain}"
        resp = self._client.get(url, headers=self._headers("GET", url))
        data = _check(resp, f"domain GET {domain}")
        if isinstance(data, dict) and isinstance(data.get("ipACL"), dict):
            return data["ipACL"]
        return data

    def set_ipacl(self, domain: str, values: list[str], acl_type: str = "black") -> Any:
        """PUT /domain/{domain}/ipacl — **full overwrite**, max 500 entries.

        Takes effect on edge nodes within ~5-10 minutes.
        """
        url = f"{API_BASE}/domain/{domain}/ipacl"
        body = json.dumps(
            {"ipACLType": acl_type, "ipACLValues": values}, separators=(",", ":")
        )
        resp = self._client.put(
            url,
            content=body.encode(),
            headers=self._headers("PUT", url, body=body,
                                  content_type="application/json"),
        )
        return _check(resp, f"ipacl PUT {domain}")