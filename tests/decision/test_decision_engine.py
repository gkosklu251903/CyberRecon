import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.decision.decision_context import DecisionContext
from core.decision.decision_engine import DecisionEngine, load_decisions, save_decisions
from models.attack_surface import DOMAIN, EXPOSURE_PUBLIC, SurfaceAsset
from models.decision import PRIORITY_CRITICAL, PRIORITY_HIGH
from models.evidence import PORT, Evidence
from models.privilege_indicator import PLATFORM_LINUX, SUDO, MitreTechniqueRef, PrivilegeIndicator
from models.secret import API_KEY, Secret
from models.vulnerability import Vulnerability, VulnerabilityMatch

ASSET_VALUE = "api.example.com"


def _asset():
    return SurfaceAsset(
        id="A-1", type=DOMAIN, value=ASSET_VALUE, exposure=90, exposure_class=EXPOSURE_PUBLIC, criticality=85
    )


def _vuln_match():
    vulnerability = Vulnerability(
        id="CVE-2021-23017",
        cve_id="CVE-2021-23017",
        title="nginx resolver off-by-one",
        description="",
        severity="HIGH",
        cvss_score=8.1,
        affected_product="nginx",
        mitre_techniques=["T1190"],
    )
    return VulnerabilityMatch(
        asset=ASSET_VALUE,
        technology="nginx",
        version="1.18.0",
        vulnerability=vulnerability,
        confidence=0.85,
        confidence_label="HIGH",
        risk_score=70,
        risk_level="HIGH",
    )


def _secret():
    return Secret(
        id="S-004",
        type=API_KEY,
        source="html",
        location=f"https://{ASSET_VALUE}/config.js",
        fingerprint="f",
        confidence=0.8,
        confidence_label="HIGH",
        severity="HIGH",
        masked_value="AKIA****",
        risk_score=65,
        risk_level="HIGH",
    )


def _privilege_indicator():
    return PrivilegeIndicator(
        id="PI-002",
        target=ASSET_VALUE,
        platform=PLATFORM_LINUX,
        category=SUDO,
        title="NOPASSWD sudo",
        description="user may run all commands",
        source="LinuxAnalyzer",
        confidence=0.6,
        confidence_label="MEDIUM",
        severity="MEDIUM",
        risk_score=50,
        risk_level="MEDIUM",
        mitre_techniques=[
            MitreTechniqueRef(
                id="T1548.003", name="Sudo and Sudo Caching", tactic="privilege-escalation", confidence="HIGH"
            )
        ],
    )


def _base_context(**kwargs):
    defaults = dict(target="example.com", assets=[_asset()])
    defaults.update(kwargs)
    return DecisionContext(**defaults)


def test_correlated_findings_on_one_asset_escalate_past_any_single_finding():
    """Ders 43 item 9/10's headline example: individually HIGH/HIGH/MEDIUM, together
    CRITICAL. 70/65/50 risk scores alone cap the risk dimension at 70 (HIGH-ish, would
    score 78/HIGH overall) - the correlation bonus (+30, capped) lifts it to 100 and the
    final score to 90/CRITICAL."""
    context = _base_context(
        vulnerabilities=[_vuln_match()], secrets=[_secret()], privilege_indicators=[_privilege_indicator()]
    )

    decisions = DecisionEngine().analyze(context)

    assert len(decisions) == 1
    decision = decisions[0]
    assert decision.id == "D-001"
    assert decision.score == 90
    assert decision.priority == PRIORITY_CRITICAL
    assert any(reason.rule_id == "R006" for reason in decision.reasons)


def test_disabling_correlation_rule_keeps_the_lower_uncorrelated_score():
    context = _base_context(
        vulnerabilities=[_vuln_match()],
        secrets=[_secret()],
        privilege_indicators=[_privilege_indicator()],
        config={"correlation": {"enabled": False}},
    )

    decisions = DecisionEngine(config={"correlation": {"enabled": False}}).analyze(context)

    assert len(decisions) == 1
    assert decisions[0].score == 78
    assert decisions[0].priority == PRIORITY_HIGH


def test_evidence_ids_mix_secret_privilege_and_cve_identifiers():
    """Item 3/10's worked examples list Evidence-chain ids alongside Secret/Vulnerability
    ids in the same `evidence_ids` list (e.g. "E-021, S-004, V-002")."""
    context = _base_context(
        vulnerabilities=[_vuln_match()], secrets=[_secret()], privilege_indicators=[_privilege_indicator()]
    )
    decision = DecisionEngine().analyze(context)[0]

    assert "S-004" in decision.evidence_ids
    assert "PI-002" in decision.evidence_ids
    assert "CVE-2021-23017" in decision.evidence_ids


def test_mitre_techniques_are_collected_from_every_contributing_finding():
    context = _base_context(
        vulnerabilities=[_vuln_match()], secrets=[_secret()], privilege_indicators=[_privilege_indicator()]
    )
    decision = DecisionEngine().analyze(context)[0]

    assert "T1190" in decision.mitre_techniques  # from the vulnerability
    assert "T1548.003" in decision.mitre_techniques  # from the SUDO privilege indicator
    assert "T1552" in decision.mitre_techniques  # generic credential-exposure mapping for secrets


def test_next_action_follows_the_dominant_category():
    context = _base_context(vulnerabilities=[_vuln_match()])
    decision = DecisionEngine().analyze(context)[0]
    assert decision.next_action == "REVIEW_VULNERABILITY"


def test_asset_with_only_recon_evidence_and_no_findings_gets_a_low_priority_decision():
    evidence = Evidence(
        id="E-001",
        type=PORT,
        source="PORT_SCANNER",
        location="22/tcp",
        description="SSH open",
        confidence=0.9,
        related_asset=ASSET_VALUE,
    )
    context = _base_context(evidence=[evidence])

    decisions = DecisionEngine().analyze(context)

    assert len(decisions) == 1
    assert decisions[0].category == "ENUMERATION"
    assert decisions[0].priority in ("LOW", "MEDIUM", "INFO")


def test_decisions_round_trip_through_the_flat_file_store(tmp_path):
    context = _base_context(vulnerabilities=[_vuln_match()])
    decisions = DecisionEngine().analyze(context)

    save_decisions("example.com", decisions, directory=tmp_path)
    loaded = load_decisions("example.com", directory=tmp_path)

    assert [decision.id for decision in loaded] == [decision.id for decision in decisions]
    assert loaded[0].score == decisions[0].score
