import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from models.target import (
    TARGET_STATUS_PENDING,
    TARGET_TYPE_DOMAIN,
    TARGET_TYPE_IP,
    TARGET_TYPE_URL,
    Target,
)


def test_infers_domain_type():
    assert Target(raw="example.com").type == TARGET_TYPE_DOMAIN


def test_infers_ip_type():
    assert Target(raw="192.168.1.10").type == TARGET_TYPE_IP


def test_infers_ipv6_type():
    assert Target(raw="::1").type == TARGET_TYPE_IP


def test_infers_url_type():
    assert Target(raw="https://example.com").type == TARGET_TYPE_URL


def test_explicit_type_is_not_overridden():
    target = Target(raw="192.168.1.10", type=TARGET_TYPE_DOMAIN)
    assert target.type == TARGET_TYPE_DOMAIN


def test_host_property_strips_scheme_and_path():
    assert Target(raw="https://example.com/path?x=1").host == "example.com"
    assert Target(raw="example.com").host == "example.com"


def test_url_property_adds_scheme_when_missing():
    assert Target(raw="example.com").url == "https://example.com"
    assert Target(raw="http://example.com").url == "http://example.com"


def test_value_property_returns_raw():
    target = Target(raw="example.com")
    assert target.value == target.raw == "example.com"


def test_defaults_are_pending_and_unknown_scope():
    target = Target(raw="example.com")
    assert target.status == TARGET_STATUS_PENDING
    assert target.scope == "UNKNOWN"
    assert target.metadata == {}


def test_each_target_gets_a_unique_id():
    first = Target(raw="example.com")
    second = Target(raw="example.com")
    assert first.id != second.id


def test_to_dict_shape():
    target = Target(raw="example.com")
    data = target.to_dict()
    assert set(data.keys()) == {"id", "value", "type", "scope", "status", "metadata"}
    assert data["value"] == "example.com"
    assert data["type"] == TARGET_TYPE_DOMAIN
