import datetime
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import dns.exception
import dns.resolver
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from cache.threat_intel_cache import ThreatIntelCache
from core.threat_intel.asn_provider import ASNProvider
from core.threat_intel.cdn_provider import CDNProvider
from core.threat_intel.certificate_provider import CertificateProvider
from core.threat_intel.domain_provider import DomainProvider
from core.threat_intel.ip_provider import IPProvider
from core.threat_intel_engine import ThreatIntelEngine

# --------------------------------------------------------------------------------------
# Fakes
# --------------------------------------------------------------------------------------


class _FakeTXTRecord:
    def __init__(self, text: str) -> None:
        self.strings = [text.encode("utf-8")]


class FakeResolver:
    """Stand-in for dns.resolver.Resolver so ASNProvider tests never touch the network."""

    def __init__(self, answers=None, error=None):
        self.answers = answers or {}
        self.error = error
        self.calls = []

    def resolve(self, name, rdtype):
        self.calls.append(name)
        if self.error is not None:
            raise self.error
        if name not in self.answers:
            raise dns.resolver.NXDOMAIN()
        return [_FakeTXTRecord(self.answers[name])]


def _generate_self_signed_cert(common_name: str, san_names):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
    )
    if san_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name) for name in san_names]), critical=False
        )
    certificate = builder.sign(private_key, hashes.SHA256())
    return certificate.public_bytes(serialization.Encoding.DER)


# --------------------------------------------------------------------------------------
# ASNProvider
# --------------------------------------------------------------------------------------


def test_asn_provider_invalid_ip_returns_empty():
    provider = ASNProvider(resolver=FakeResolver())
    assert provider.lookup("not-an-ip") == {}


def test_asn_provider_private_ip_skips_lookup_entirely():
    fake = FakeResolver()
    provider = ASNProvider(resolver=fake)

    result = provider.lookup("192.168.1.5")

    assert result["confidence"] == 0.0
    assert result["asn"] is None
    assert fake.calls == []  # private ranges never trigger a network query


def test_asn_provider_timeout_returns_empty():
    provider = ASNProvider(resolver=FakeResolver(error=dns.exception.Timeout()))
    assert provider.lookup("93.184.216.34") == {}


def test_asn_provider_unavailable_returns_empty():
    provider = ASNProvider(resolver=FakeResolver(error=dns.resolver.NoNameservers()))
    assert provider.lookup("93.184.216.34") == {}


def test_asn_provider_empty_response_returns_empty():
    provider = ASNProvider(resolver=FakeResolver(answers={}))
    assert provider.lookup("93.184.216.34") == {}


def test_asn_provider_success_parses_asn_org_and_confidence():
    answers = {
        "34.216.184.93.origin.asn.cymru.com": "64500 | 93.184.216.0/24 | US | ARIN | 2000-01-01",
        "AS64500.asn.cymru.com": "64500 | US | ARIN | 2000-01-01 | EXAMPLE-NET, US",
    }
    provider = ASNProvider(resolver=FakeResolver(answers=answers))

    result = provider.lookup("93.184.216.34")

    assert result["asn"] == "AS64500"
    assert result["organization"] == "EXAMPLE-NET, US"
    assert result["country"] == "US"
    assert result["network"] == "93.184.216.0/24"
    assert result["confidence"] == 0.99


# --------------------------------------------------------------------------------------
# IPProvider
# --------------------------------------------------------------------------------------


def test_ip_provider_invalid_ip_returns_empty():
    provider = IPProvider(asn_provider=ASNProvider(resolver=FakeResolver()))
    assert provider.lookup("garbage") == {}


def test_ip_provider_classifies_cloud_hosting_from_org_name():
    answers = {
        "34.216.184.93.origin.asn.cymru.com": "16509 | 93.184.216.0/24 | US | ARIN | 2000-01-01",
        "AS16509.asn.cymru.com": "16509 | US | ARIN | 2000-01-01 | AMAZON-AES, US",
    }
    provider = IPProvider(asn_provider=ASNProvider(resolver=FakeResolver(answers=answers)))

    result = provider.lookup("93.184.216.34", reverse_dns="ec2-203-0-113-10.example.com")

    assert result["hosting_type"] == "Cloud"
    assert result["reverse_dns"] == "ec2-203-0-113-10.example.com"
    assert result["evidence"]


def test_ip_provider_unknown_org_defaults_to_unknown_hosting_type():
    answers = {
        "34.216.184.93.origin.asn.cymru.com": "64500 | 93.184.216.0/24 | US | ARIN | 2000-01-01",
        "AS64500.asn.cymru.com": "64500 | US | ARIN | 2000-01-01 | SOME-RANDOM-ORG",
    }
    provider = IPProvider(asn_provider=ASNProvider(resolver=FakeResolver(answers=answers)))

    result = provider.lookup("93.184.216.34")

    assert result["hosting_type"] == "Unknown"


# --------------------------------------------------------------------------------------
# CertificateProvider
# --------------------------------------------------------------------------------------


def test_certificate_provider_empty_response_returns_zero_confidence():
    provider = CertificateProvider(connector=lambda domain, port: None)
    result = provider.lookup("example.com")
    assert result == {"confidence": 0.0}


def test_certificate_provider_connector_error_returns_zero_confidence():
    def _raise(domain, port):
        raise TimeoutError("connection timed out")

    provider = CertificateProvider(connector=_raise)
    result = provider.lookup("example.com")

    assert result["confidence"] == 0.0
    assert "timed out" in result["errors"]


def test_certificate_provider_invalid_domain_short_circuits():
    provider = CertificateProvider(connector=lambda domain, port: None)
    assert provider.lookup("") == {"confidence": 0.0}


def test_certificate_provider_extracts_san_and_fingerprint():
    cert_der = _generate_self_signed_cert(
        "example.com", ["example.com", "api.example.com", "www.example.com"]
    )
    provider = CertificateProvider(connector=lambda domain, port: cert_der)

    result = provider.lookup("example.com")

    assert result["common_name"] == "example.com"
    assert set(result["san"]) == {"example.com", "api.example.com", "www.example.com"}
    assert result["fingerprint_sha256"]
    assert result["confidence"] == 0.95


# --------------------------------------------------------------------------------------
# CDNProvider
# --------------------------------------------------------------------------------------


def test_cdn_provider_no_evidence_returns_not_detected():
    result = CDNProvider().detect(dns_records={}, headers={})
    assert result == {"detected": False, "providers": [], "confidence": 0.0, "evidence": []}


def test_cdn_provider_detects_via_dns_only():
    dns_records = {"CNAME": ["site.cdn.cloudflare.net"]}
    result = CDNProvider().detect(dns_records=dns_records, headers={})

    assert result["detected"] is True
    assert result["providers"] == ["Cloudflare"]
    assert result["confidence"] == pytest.approx(0.65)


def test_cdn_provider_confidence_calculation_increases_with_header_evidence():
    dns_records = {"CNAME": ["site.cdn.cloudflare.net"]}
    headers = {"CF-RAY": "abc123"}

    result = CDNProvider().detect(dns_records=dns_records, headers=headers)

    assert result["detected"] is True
    assert result["confidence"] > 0.65
    assert len(result["evidence"]) == 2


# --------------------------------------------------------------------------------------
# DomainProvider
# --------------------------------------------------------------------------------------


def test_domain_provider_invalid_domain_returns_empty():
    assert DomainProvider().lookup("") == {}


def test_domain_provider_whois_error_is_handled():
    def _raise(domain):
        raise ConnectionError("whois server unreachable")

    provider = DomainProvider(whois_client=_raise)
    result = provider.lookup("example.com", dns_records={})

    assert result["registrar"] is None
    assert result["confidence"] == 0.0


def test_domain_provider_passive_subdomains_dedupes_across_sources():
    provider = DomainProvider()
    dns_records = {"CNAME": ["api.example.com"], "A": ["api.example.com", "not-related.org"]}
    san_hostnames = ["api.example.com", "www.example.com", "example.com"]

    entries = provider.passive_subdomains(
        "example.com", dns_records, san_hostnames, "2026-07-29T00:00:00+00:00"
    )

    by_host = {entry["hostname"]: entry for entry in entries}
    assert set(by_host) == {"api.example.com", "www.example.com"}
    assert "not-related.org" not in by_host
    assert "example.com" not in by_host  # the apex domain itself is not a subdomain
    assert by_host["api.example.com"]["source"] == "certificate_transparency+dns"
    assert by_host["api.example.com"]["confidence"] == 0.9
    assert by_host["www.example.com"]["source"] == "certificate_transparency"


# --------------------------------------------------------------------------------------
# ThreatIntelCache
# --------------------------------------------------------------------------------------


def test_cache_miss_returns_none():
    cache = ThreatIntelCache()
    assert cache.get("ip:93.184.216.34") is None


def test_cache_hit_returns_stored_value_and_bumps_last_seen():
    clock = {"now": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)}
    cache = ThreatIntelCache(ttl_hours=24, now_fn=lambda: clock["now"])

    cache.set("ip:93.184.216.34", {"asn": "AS64500"}, confidence=0.99, source="asn_cymru_dns")
    clock["now"] += datetime.timedelta(hours=1)
    hit = cache.get("ip:93.184.216.34")

    assert hit is not None
    assert hit.value == {"asn": "AS64500"}
    assert hit.first_seen == datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    assert hit.last_seen == datetime.datetime(2026, 1, 1, 1, tzinfo=datetime.timezone.utc)


def test_cache_expiration_evicts_stale_entry():
    clock = {"now": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)}
    cache = ThreatIntelCache(ttl_hours=1, now_fn=lambda: clock["now"])

    cache.set("ip:93.184.216.34", {"asn": "AS64500"}, confidence=0.99, source="asn_cymru_dns")
    clock["now"] += datetime.timedelta(hours=2)

    assert cache.get("ip:93.184.216.34") is None
    assert cache.size() == 0


def test_cache_refresh_preserves_first_seen():
    clock = {"now": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)}
    cache = ThreatIntelCache(ttl_hours=24, now_fn=lambda: clock["now"])

    cache.set("ip:93.184.216.34", {"asn": "AS64500"}, confidence=0.9, source="asn_cymru_dns")
    clock["now"] += datetime.timedelta(hours=2)
    refreshed = cache.set("ip:93.184.216.34", {"asn": "AS64500"}, confidence=0.99, source="asn_cymru_dns")

    assert refreshed.first_seen == datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc)
    assert refreshed.last_seen == clock["now"]


# --------------------------------------------------------------------------------------
# ThreatIntelEngine (orchestration + duplicate-lookup avoidance)
# --------------------------------------------------------------------------------------


class _CountingIPProvider:
    name = "counting_ip_provider"

    def __init__(self):
        self.calls = 0

    def lookup(self, indicator, reverse_dns=None):
        self.calls += 1
        return {"asn": "AS64500", "organization": "Example Org", "hosting_type": "Hosting", "confidence": 0.9}


def test_engine_invalid_domain_returns_empty_report():
    engine = ThreatIntelEngine()
    report = engine.analyze(domain="", ip_addresses=[], dns_records={}, headers={})
    assert report == {"ip": [], "domain": {}, "certificate": {}, "cdn": {}}


def test_engine_duplicate_ip_lookup_is_served_from_cache():
    """Ders 27 item 12: the same IP looked up twice in one run must not re-query the
    provider a second time - the cache should serve the duplicate intelligence."""
    counting_provider = _CountingIPProvider()
    engine = ThreatIntelEngine(
        ip_provider=counting_provider,
        certificate_provider=CertificateProvider(connector=lambda domain, port: None),
    )

    engine.analyze(domain="example.com", ip_addresses=["93.184.216.34"], dns_records={}, headers={})
    engine.analyze(domain="example.com", ip_addresses=["93.184.216.34"], dns_records={}, headers={})

    assert counting_provider.calls == 1


def test_engine_builds_full_report_shape():
    cert_der = _generate_self_signed_cert("example.com", ["example.com", "api.example.com"])
    engine = ThreatIntelEngine(
        ip_provider=IPProvider(
            asn_provider=ASNProvider(
                resolver=FakeResolver(
                    answers={
                        "34.216.184.93.origin.asn.cymru.com": "64500 | 93.184.216.0/24 | US | ARIN | 2000-01-01",
                        "AS64500.asn.cymru.com": "64500 | US | ARIN | 2000-01-01 | EXAMPLE-NET, US",
                    }
                )
            )
        ),
        certificate_provider=CertificateProvider(connector=lambda domain, port: cert_der),
    )

    report = engine.analyze(
        domain="example.com",
        ip_addresses=["93.184.216.34"],
        dns_records={"NS": ["ns1.example.com"]},
        headers={},
        reverse_dns={"93.184.216.34": "host.example.com"},
    )

    assert report["ip"][0]["asn"] == "AS64500"
    assert report["ip"][0]["reverse_dns"] == "host.example.com"
    assert report["certificate"]["san"] == ["example.com", "api.example.com"]
    assert report["domain"]["nameservers"] == ["ns1.example.com"]
    assert any(entry["hostname"] == "api.example.com" for entry in report["domain"]["passive_subdomains"])
    assert report["cdn"]["detected"] is False
