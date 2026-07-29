import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.passive_recon.normalizer import AssetNormalizer


def test_normalizes_hostname_case_and_trailing_dot():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("domain", "EXAMPLE.COM") == "example.com"
    assert normalizer.normalize("domain", "example.com.") == "example.com"


def test_normalizes_url_to_hostname():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("domain", "https://example.com") == "example.com"
    assert normalizer.normalize("subdomain", "https://API.example.com/path") == "api.example.com"


def test_normalizes_ip_address():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("ip", "93.184.216.34") == "93.184.216.34"
    assert normalizer.normalize("ip", "  93.184.216.34  ") == "93.184.216.34"


def test_invalid_ip_returns_none():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("ip", "not-an-ip") is None


def test_normalizes_asn_with_or_without_prefix():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("asn", "64500") == "AS64500"
    assert normalizer.normalize("asn", "AS64500") == "AS64500"
    assert normalizer.normalize("asn", "as64500") == "AS64500"


def test_invalid_asn_returns_none():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("asn", "not-an-asn") is None


def test_empty_and_none_values_return_none():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("domain", "") is None
    assert normalizer.normalize("domain", "   ") is None
    assert normalizer.normalize("domain", None) is None


def test_unknown_type_falls_back_to_stripped_value():
    normalizer = AssetNormalizer()
    assert normalizer.normalize("certificate", "  abc123  ") == "abc123"
