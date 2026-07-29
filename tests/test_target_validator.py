import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.validators.target_validator import TargetValidator
from models.target import TARGET_TYPE_DOMAIN, TARGET_TYPE_IP, TARGET_TYPE_URL


def test_valid_domain():
    result = TargetValidator().validate("example.com")
    assert result.valid is True
    assert result.target_type == TARGET_TYPE_DOMAIN


def test_valid_subdomain():
    result = TargetValidator().validate("test.example.com")
    assert result.valid is True
    assert result.target_type == TARGET_TYPE_DOMAIN


def test_valid_ip():
    result = TargetValidator().validate("192.168.1.10")
    assert result.valid is True
    assert result.target_type == TARGET_TYPE_IP


def test_valid_url():
    result = TargetValidator().validate("https://example.com")
    assert result.valid is True
    assert result.target_type == TARGET_TYPE_URL


def test_invalid_empty_target():
    result = TargetValidator().validate("")
    assert result.valid is False
    assert result.target_type is None
    assert "empty" in result.reason


def test_invalid_whitespace_target():
    result = TargetValidator().validate("invalid target")
    assert result.valid is False
    assert result.reason is not None


def test_invalid_url_without_hostname():
    result = TargetValidator().validate("https://")
    assert result.valid is False


def test_invalid_non_http_scheme_falls_through_to_domain_check():
    result = TargetValidator().validate("ftp://example.com")
    assert result.valid is False


def test_invalid_bare_word_with_no_dot():
    result = TargetValidator().validate("notadomain")
    assert result.valid is False


def test_whitespace_only_target_is_invalid():
    result = TargetValidator().validate("   ")
    assert result.valid is False


def test_none_is_treated_as_empty():
    result = TargetValidator().validate(None)
    assert result.valid is False
