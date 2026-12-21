import json

import pytest

from qiniu_logs.blacklist import (
    IP_ACL_MAX,
    dedupe,
    extract_acl_values,
    merge_blacklist,
    normalize,
)
from qiniu_logs.client import DomainClient


def test_normalize_plain_ip():
    assert normalize(" 1.2.3.4 ") == "1.2.3.4"


def test_normalize_cidr_host_bits():
    assert normalize("10.0.0.7/24") == "10.0.0.0/24"


def test_normalize_exact_cidr():
    assert normalize("192.168.0.0/16") == "192.168.0.0/16"


def test_normalize_ipv6():
    assert normalize("2001:db8::1") == "2001:db8::1"
    assert normalize("2001:db8::/48") == "2001:db8::/48"


def test_normalize_invalid_raises():
    with pytest.raises(ValueError):
        normalize("999.1.1.1")


def test_dedupe_keeps_order():
    assert dedupe(["2.2.2.2", "1.1.1.1", "2.2.2.2", "bogus"]) == ["2.2.2.2", "1.1.1.1"]


def test_merge_basic():
    plan = merge_blacklist(["1.1.1.1"], ["1.1.1.1", "2.2.2.2", "3.3.3.3"])
    assert plan["current"] == ["1.1.1.1"]
    assert plan["added"] == ["2.2.2.2", "3.3.3.3"]
    assert plan["final"] == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]
    assert plan["overflow"] == []


def test_merge_cap_overflow():
    current = [f"10.0.{i // 256}.{i % 256}" for i in range(499)]
    candidates = ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"]
    plan = merge_blacklist(current, candidates)
    assert len(plan["final"]) == IP_ACL_MAX
    assert plan["added"] == ["1.1.1.1"]
    assert plan["overflow"] == ["2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"]


def test_extract_acl_values_shapes():
    assert extract_acl_values(
        {"ipACLValues": ["1.1.1.1", "2.2.2.0/24"]}
    ) == ["1.1.1.1", "2.2.2.0/24"]
    assert extract_acl_values([{"ip": "3.3.3.3"}, "4.4.4.4"]) == ["3.3.3.3", "4.4.4.4"]
    assert extract_acl_values({"data": {"ipACLValues": ["5.5.5.5"]}}) == ["5.5.5.5"]
    assert extract_acl_values({}) == []
    assert extract_acl_values(None) == []


def test_extract_from_domain_detail():
    """Live shape (2026-12-19): GET /domain/{d} detail → ipACL block; a raw
    detail dict with the nested 'ipACL' key must extract too."""
    values = ["183.239.15.0/24", "240e:978:a0b:40d::/64"]
    block = {"ipACLType": "black", "ipACLValues": values}
    assert extract_acl_values(block) == values
    detail = {
        "name": "blog.yahui.wang",
        "ipACL": block,
        "uaACL": {"enable": "on", "ruleType": "black", "userAgent": ["-"]},
    }
    assert extract_acl_values(detail) == values


def test_domain_client_get_ipacl_reads_detail():
    """get_ipacl hits /domain/{d} — the dedicated /ipacl GET route doesn't
    exist (live-verified: router-plaintext 404 even when the list is set) —
    and unwraps the ipACL block."""
    payload = {
        "name": "d.example.com",
        "ipACL": {"ipACLType": "black", "ipACLValues": ["9.9.9.0/24"]},
    }
    calls: list[str] = []

    class _Resp:
        status_code = 200
        text = json.dumps(payload)

        def json(self):
            return payload

    class _FakeHTTP:
        def get(self, url, headers=None):
            calls.append(url)
            return _Resp()

    c = DomainClient("ak", "sk", client=_FakeHTTP())
    assert c.get_ipacl("d.example.com") == payload["ipACL"]
    assert calls == ["https://api.qiniu.com/domain/d.example.com"]