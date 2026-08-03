import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.passive_recon.collector import PassiveReconCollector
from core.passive_recon.confidence import AssetConfidenceCalculator
from core.passive_recon.pipeline import PassiveReconPipeline
from core.passive_recon.scope_manager import ScopeConfig


def _network_report():
    return {
        "domain": "example.com",
        "ip_addresses": ["93.184.216.34"],
        "reverse_dns": {"93.184.216.34": "host.example.com"},
        "dns_records": {"NS": ["ns1.example.com"]},
    }


def _threat_intel_report():
    return {
        "ip": [
            {
                "address": "93.184.216.34",
                "asn": "AS64500",
                "organization": "Example Net, US",
                "country": "US",
                "network": "93.184.216.0/24",
                "hosting_type": "Hosting",
                "reverse_dns": "host.example.com",
                "confidence": 0.99,
            }
        ],
        "domain": {
            "domain": "example.com",
            "registrar": None,
            "nameservers": ["ns1.example.com"],
            "passive_subdomains": [
                {
                    "hostname": "api.example.com",
                    "source": "certificate_transparency+dns",
                    "confidence": 0.9,
                    "first_seen": "2026-07-29T00:00:00+00:00",
                    "last_seen": "2026-07-29T00:00:00+00:00",
                }
            ],
            "confidence": 0.9,
        },
        "certificate": {
            "common_name": "example.com",
            "issuer": "Example CA",
            "san": ["example.com", "api.example.com", "external-company.com"],
            "valid_from": "2026-01-01T00:00:00+00:00",
            "valid_until": "2027-01-01T00:00:00+00:00",
            "fingerprint_sha256": "deadbeef",
            "confidence": 0.95,
        },
        "cdn": {"detected": False, "providers": [], "confidence": 0.0, "evidence": []},
    }


# --------------------------------------------------------------------------------------
# Collector
# --------------------------------------------------------------------------------------


def test_collector_emits_domain_ip_asn_org_certificate_and_subdomains():
    raw = PassiveReconCollector().collect("example.com", _network_report(), _threat_intel_report())

    types = {item.type for item in raw}
    assert types == {"domain", "ip", "asn", "organization", "certificate", "subdomain"}

    subdomain_hostnames = {item.value for item in raw if item.type == "subdomain"}
    # from reverse_dns, certificate SAN, and threat_intel passive_subdomains
    assert subdomain_hostnames == {
        "host.example.com",
        "example.com",
        "api.example.com",
        "external-company.com",
    }


def test_collector_splits_compound_sources():
    raw = PassiveReconCollector().collect("example.com", {}, _threat_intel_report())
    api_sources = {
        item.source for item in raw if item.type == "subdomain" and item.value == "api.example.com"
    }
    assert api_sources >= {"certificate_transparency", "dns"}


def test_collector_makes_no_assumptions_about_missing_data():
    raw = PassiveReconCollector().collect("example.com", {}, {})
    assert [item.type for item in raw] == ["domain"]


# --------------------------------------------------------------------------------------
# Confidence
# --------------------------------------------------------------------------------------


def test_confidence_scales_with_independent_source_count():
    calculator = AssetConfidenceCalculator()

    score_one, label_one = calculator.score(1)
    score_two, label_two = calculator.score(2)
    score_three, label_three = calculator.score(3)

    assert score_one < score_two < score_three
    assert label_one == "Medium"
    assert label_two == "High"
    assert label_three == "Very High"


# --------------------------------------------------------------------------------------
# Pipeline (end-to-end)
# --------------------------------------------------------------------------------------


def test_pipeline_builds_full_asset_inventory():
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
    )

    assert report["target"] == "example.com"
    assert report["summary"]["domains"] == 1
    assert report["summary"]["ips"] == 1
    assert report["summary"]["asns"] == 1
    assert report["summary"]["organizations"] == 1
    assert report["summary"]["certificates"] == 1
    assert report["summary"]["total_assets"] == sum(
        report["summary"][key]
        for key in ("domains", "subdomains", "ips", "asns", "certificates", "organizations")
    )


def test_pipeline_certificate_san_matching_target_becomes_domain_not_subdomain():
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
    )

    domain_values = {asset["value"] for asset in report["assets"]["domains"]}
    subdomain_values = {asset["value"] for asset in report["assets"]["subdomains"]}
    assert domain_values == {"example.com"}
    assert "example.com" not in subdomain_values


def test_pipeline_default_scope_restricts_to_target_and_subdomains():
    """No explicit scope_config: only example.com and its subdomains should be in scope -
    external-company.com from the certificate SAN must be flagged out of scope."""
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
    )

    by_value = {asset["value"]: asset for asset in report["assets"]["subdomains"]}
    assert by_value["api.example.com"]["scope"] == "IN_SCOPE"
    assert by_value["host.example.com"]["scope"] == "IN_SCOPE"
    assert by_value["external-company.com"]["scope"] == "OUT_OF_SCOPE"
    assert report["summary"]["out_of_scope"] == 1


def test_pipeline_explicit_scope_config_extends_allowed_domains():
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
        scope_config=ScopeConfig(allowed_domains=["external-company.com"], allow_subdomains=True),
    )

    by_value = {asset["value"]: asset for asset in report["assets"]["subdomains"]}
    assert by_value["external-company.com"]["scope"] == "IN_SCOPE"
    assert report["summary"]["out_of_scope"] == 0


def test_pipeline_source_tracking_survives_deduplication():
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
    )

    api_asset = next(asset for asset in report["assets"]["subdomains"] if asset["value"] == "api.example.com")
    assert set(api_asset["sources"]) == {"certificate_transparency", "dns"}
    assert api_asset["confidence_label"] == "High"


def test_pipeline_primary_target_active_flag():
    active_report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
        primary_target_active=True,
    )
    unknown_report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
        primary_target_active=None,
    )

    active_domain = active_report["assets"]["domains"][0]
    unknown_domain = unknown_report["assets"]["domains"][0]
    assert active_domain["status"] == "ACTIVE"
    assert unknown_domain["status"] == "UNKNOWN"


def test_pipeline_never_marks_passively_discovered_assets_active():
    """Ders 28 item 7: only the actively-fetched primary target may be ACTIVE - every
    other passively discovered asset (subdomains, IPs, ...) must stay UNKNOWN."""
    report = PassiveReconPipeline().run(
        target_domain="example.com",
        network_report=_network_report(),
        threat_intel_report=_threat_intel_report(),
        primary_target_active=True,
    )

    non_domain_assets = [
        asset
        for group in ("subdomains", "ips", "asns", "certificates", "organizations")
        for asset in report["assets"][group]
    ]
    assert all(asset["status"] == "UNKNOWN" for asset in non_domain_assets)


def test_pipeline_invalid_target_returns_empty_report():
    report = PassiveReconPipeline().run(target_domain="", network_report={}, threat_intel_report={})
    assert report["assets"] == {
        "domains": [],
        "subdomains": [],
        "ips": [],
        "asns": [],
        "certificates": [],
        "organizations": [],
    }
    assert report["summary"]["total_assets"] == 0
