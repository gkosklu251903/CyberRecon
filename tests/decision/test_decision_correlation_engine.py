import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.decision.correlation_engine import GLOBAL_ASSET_KEY, CorrelationEngine
from core.decision.decision_context import DecisionContext
from models.attack_surface import DOMAIN, EXPOSURE_PUBLIC, SurfaceAsset
from models.evidence import PORT, Evidence
from models.secret import API_KEY, Secret
from models.vulnerability import Vulnerability, VulnerabilityMatch


def _asset(value="api.example.com", exposure=90, criticality=80):
    return SurfaceAsset(
        id="A-1",
        type=DOMAIN,
        value=value,
        exposure=exposure,
        exposure_class=EXPOSURE_PUBLIC,
        criticality=criticality,
    )


def _vuln_match(asset_value):
    vulnerability = Vulnerability(
        id="CVE-2021-23017",
        cve_id="CVE-2021-23017",
        title="nginx resolver off-by-one",
        description="",
        severity="HIGH",
        cvss_score=8.1,
        affected_product="nginx",
    )
    return VulnerabilityMatch(
        asset=asset_value,
        technology="nginx",
        version="1.18.0",
        vulnerability=vulnerability,
        confidence=0.9,
        confidence_label="HIGH",
        risk_score=85,
        risk_level="HIGH",
    )


def _secret(location):
    return Secret(
        id="S-001",
        type=API_KEY,
        source="html",
        location=location,
        fingerprint="abc123",
        confidence=0.8,
        confidence_label="HIGH",
        severity="HIGH",
        masked_value="AKIA****",
        risk_score=70,
        risk_level="HIGH",
    )


def test_vulnerability_and_secret_on_same_asset_are_grouped_together():
    """Ders 43 item 9's correlation contract: findings sharing an asset must land in one
    AssetGroup so the engine can weigh them together, not as isolated findings."""
    asset = _asset()
    context = DecisionContext(
        target="example.com",
        assets=[asset],
        vulnerabilities=[_vuln_match("api.example.com")],
        secrets=[_secret("https://api.example.com/config.js")],
    )

    groups = CorrelationEngine().correlate(context)
    assert len(groups) == 1
    group = groups[0]
    assert group.asset_key == "api.example.com"
    assert len(group.vulnerabilities) == 1
    assert len(group.secrets) == 1
    assert sorted(group.finding_categories) == ["SECRET", "VULNERABILITY"]


def test_findings_with_no_asset_match_fall_into_the_global_group():
    context = DecisionContext(target="example.com", secrets=[_secret("unknown-host.internal/app.js")])
    groups = CorrelationEngine().correlate(context)
    assert len(groups) == 1
    assert groups[0].asset_key == GLOBAL_ASSET_KEY


def test_every_known_asset_gets_a_group_even_with_no_findings():
    context = DecisionContext(target="example.com", assets=[_asset(), _asset(value="db.example.com")])
    groups = CorrelationEngine().correlate(context)
    keys = {group.asset_key for group in groups}
    assert keys == {"api.example.com", "db.example.com"}
    assert all(group.is_empty for group in groups)


def test_evidence_is_grouped_by_related_asset():
    evidence = Evidence(
        id="E-001",
        type=PORT,
        source="PORT_SCANNER",
        location="22/tcp",
        description="SSH open",
        confidence=0.9,
        related_asset="api.example.com",
    )
    context = DecisionContext(target="example.com", assets=[_asset()], evidence=[evidence])
    groups = CorrelationEngine().correlate(context)
    group = next(group for group in groups if group.asset_key == "api.example.com")
    assert group.evidence == [evidence]
