import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.progress_engine import ProgressEngine
from models.evidence import FLAG, PORT, PRIVILEGE_ESCALATION, RECON, SECRET, VULNERABILITY, Evidence

CONFIG = {
    "progress": {
        "enabled": True,
        "requires_manual_evidence": ["privilege_escalation", "flag_evidence"],
        "requires_user_confirmation": ["privilege_escalation"],
    }
}


def _evidence(evidence_type, source="TEST"):
    return Evidence(
        id="E-001",
        type=evidence_type,
        source=source,
        location="loc",
        description="desc",
        confidence=1.0,
        related_asset="example.com",
        timestamp="2026-01-01T00:00:00Z",
    )


def test_stage_with_evidence_is_completed():
    """Item 11's worked example: at least one port found -> port_discovery COMPLETED."""
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON), _evidence(PORT)])

    assert result["stages"]["port_discovery"] == "COMPLETED"


def test_automatic_stage_without_evidence_is_in_progress():
    """Item 11's worked example: vulnerability analysis with no matches yet -> IN_PROGRESS."""
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON)])

    assert result["stages"]["vulnerability_analysis"] == "IN_PROGRESS"


def test_manual_stage_without_evidence_is_not_started():
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON)])

    assert result["stages"]["privilege_escalation"] == "NOT_STARTED"
    assert result["stages"]["flag_evidence"] == "NOT_STARTED"


def test_manual_stage_with_evidence_is_completed():
    """`flag_evidence` has no user-confirmation requirement, so any evidence completes
    it - unlike `privilege_escalation` (Ders 42 item 22, tested separately below)."""
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON), _evidence(FLAG)])

    assert result["stages"]["flag_evidence"] == "COMPLETED"


def test_auto_detected_privilege_indicator_only_reaches_in_progress():
    """Ders 42 item 22's explicit rule: "Indicator found ≠ Privilege escalation
    completed" - an auto-detected indicator (source != USER) caps the stage at
    IN_PROGRESS, it never auto-completes."""
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON), _evidence(PRIVILEGE_ESCALATION, source="LinuxAnalyzer")])

    assert result["stages"]["privilege_escalation"] == "IN_PROGRESS"


def test_user_confirmed_privilege_escalation_is_completed():
    """Ders 42 item 22: a human attesting they actually achieved escalation (source
    USER) does complete the stage."""
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON), _evidence(PRIVILEGE_ESCALATION, source="USER")])

    assert result["stages"]["privilege_escalation"] == "COMPLETED"


def test_percent_matches_ders_worked_example():
    """Item 12's worked example: 6 of 9 stages completed -> 66%."""
    engine = ProgressEngine(CONFIG)
    evidence = [
        _evidence(RECON),
        _evidence(PORT),
        _evidence("SERVICE"),
        _evidence("ENDPOINT"),
        _evidence("TECHNOLOGY"),
        _evidence(SECRET),
    ]

    result = engine.evaluate(evidence)

    assert result["completed"] == 6
    assert result["percent"] == 66


def test_full_completion_is_100_percent():
    engine = ProgressEngine(CONFIG)
    all_types = [RECON, PORT, "SERVICE", "ENDPOINT", "TECHNOLOGY", SECRET, VULNERABILITY, FLAG]

    evidence = [_evidence(t) for t in all_types]
    evidence.append(_evidence(PRIVILEGE_ESCALATION, source="USER"))
    result = engine.evaluate(evidence)

    assert result["percent"] == 100
    assert result["completed"] == 9
