import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.progress_engine import ProgressEngine
from models.evidence import FLAG, PORT, PRIVILEGE_ESCALATION, RECON, SECRET, VULNERABILITY, Evidence

CONFIG = {"progress": {"enabled": True, "requires_manual_evidence": ["privilege_escalation", "flag_evidence"]}}


def _evidence(evidence_type):
    return Evidence(
        id="E-001",
        type=evidence_type,
        source="TEST",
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
    engine = ProgressEngine(CONFIG)

    result = engine.evaluate([_evidence(RECON), _evidence(PRIVILEGE_ESCALATION), _evidence(FLAG)])

    assert result["stages"]["privilege_escalation"] == "COMPLETED"
    assert result["stages"]["flag_evidence"] == "COMPLETED"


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
    all_types = [
        RECON,
        PORT,
        "SERVICE",
        "ENDPOINT",
        "TECHNOLOGY",
        SECRET,
        VULNERABILITY,
        PRIVILEGE_ESCALATION,
        FLAG,
    ]

    result = engine.evaluate([_evidence(t) for t in all_types])

    assert result["percent"] == 100
    assert result["completed"] == 9
