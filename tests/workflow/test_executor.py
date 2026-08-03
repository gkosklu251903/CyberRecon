import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_context import WorkflowContext
from core.workflow.workflow_executor import WorkflowExecutor, WorkflowStepError
from models.attack_surface import DOMAIN, ENDPOINT, EXPOSURE_PUBLIC, SurfaceAsset
from models.secret import API_KEY, Secret
from models.vulnerability import Vulnerability, VulnerabilityMatch

ASSET_VALUE = "api.example.com"


def _asset(**overrides):
    defaults = dict(
        id="A-1",
        type=DOMAIN,
        value=ASSET_VALUE,
        exposure=90,
        exposure_class=EXPOSURE_PUBLIC,
        criticality=80,
        technologies=["nginx", "php"],
    )
    defaults.update(overrides)
    return SurfaceAsset(**defaults)


def test_recon_reuses_a_checkpointed_scan_result_without_touching_the_network():
    """Ders 44 item 8 - the whole point of persisting the raw scan result in a
    checkpoint: resuming must not re-scan the network."""
    context = WorkflowContext(target="example.com")
    context.metadata["scan_result"] = {"graph": {}}

    result = WorkflowExecutor()._run_recon(context)

    assert "Reused" in result.warnings[0]


def test_technology_detection_collects_technologies_from_discovered_assets():
    context = WorkflowContext(
        target="example.com",
        assets=[
            _asset(technologies=["nginx"]),
            _asset(id="A-2", value="db.example.com", technologies=["postgres"]),
        ],
    )
    result = WorkflowExecutor()._run_technology_detection(context)

    assert context.metadata["technologies"] == ["nginx", "postgres"]
    assert result.warnings == []


def test_technology_detection_warns_when_nothing_was_detected():
    context = WorkflowContext(target="example.com", assets=[_asset(technologies=[])])
    result = WorkflowExecutor()._run_technology_detection(context)
    assert result.warnings


def test_web_enumeration_only_counts_web_shaped_assets():
    web_asset = _asset(id="A-2", type=ENDPOINT, value="api.example.com/login")
    context = WorkflowContext(target="example.com", assets=[_asset(), web_asset])
    result = WorkflowExecutor()._run_web_enumeration(context)

    assert context.metadata["web_assets"] == ["api.example.com/login"]
    assert result.warnings == []


def test_privilege_intelligence_is_skipped_by_default():
    """Ders 44's safety boundary: never probe the local machine unless explicitly
    opted in via --privilege-evidence/--local-privilege."""
    context = WorkflowContext(target="example.com", configuration={})
    result = WorkflowExecutor()._run_privilege_intelligence(context)

    assert result.skipped is True
    assert "Opt-in" in result.skip_reason
    assert context.privilege_indicators == []


def test_privilege_intelligence_raises_for_a_missing_evidence_path():
    context = WorkflowContext(
        target="example.com", configuration={"privilege_evidence": "/no/such/path.json"}
    )
    try:
        WorkflowExecutor()._run_privilege_intelligence(context)
    except WorkflowStepError as error:
        assert "not found" in str(error)
    else:
        raise AssertionError("expected WorkflowStepError")


def test_decision_engine_step_builds_evidence_and_decisions_from_prior_step_output():
    """End-to-end wiring check: Secret Intelligence + Vulnerability Correlation output
    (already on the context by the time this step runs) becomes one correlated Decision,
    same as Ders 43's own decision_engine tests."""
    vulnerability = Vulnerability(
        id="CVE-2021-23017",
        cve_id="CVE-2021-23017",
        title="nginx off-by-one",
        description="",
        severity="HIGH",
        cvss_score=8.1,
        affected_product="nginx",
    )
    match = VulnerabilityMatch(
        asset=ASSET_VALUE,
        technology="nginx",
        version="1.18.0",
        vulnerability=vulnerability,
        confidence=0.85,
        confidence_label="HIGH",
        risk_score=70,
        risk_level="HIGH",
    )
    secret = Secret(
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
    context = WorkflowContext(
        target="example.com",
        assets=[_asset()],
        vulnerabilities=[match],
        secrets=[secret],
    )
    context.metadata["scan_result"] = {"graph": {}}
    context.metadata["attack_surface"] = None  # EvidenceManager.build tolerates None
    context.metadata["job_target_host"] = ASSET_VALUE

    result = WorkflowExecutor()._run_decision_engine(context)

    assert result.warnings == []
    assert len(context.decisions) == 1
    assert context.decisions[0].priority in ("HIGH", "CRITICAL")
    assert context.evidence  # EvidenceManager produced at least one Evidence item


def test_report_generation_writes_a_json_report(tmp_path):
    from models.decision import Decision

    context = WorkflowContext(target="example.com")
    context.metadata["job_target_host"] = "example.com"
    context.metadata["job_target_url"] = "https://example.com"
    context.metadata["workflow_id"] = "WF-TEST"
    context.decisions = [
        Decision(id="D-001", title="Review it", category="VULNERABILITY", priority="HIGH", score=80)
    ]
    context.configuration = {"report_formats": ["json"], "report_dir": str(tmp_path)}

    result = WorkflowExecutor()._run_report_generation(context)

    assert result.warnings == []
    assert "json" in context.reports
    assert Path(context.reports["json"]).exists()
