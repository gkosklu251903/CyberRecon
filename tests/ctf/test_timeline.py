import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.timeline import Timeline
from models.evidence import PORT, RECON, SECRET, Evidence


def _evidence(id_, evidence_type, timestamp):
    return Evidence(
        id=id_,
        type=evidence_type,
        source="TEST",
        location="loc",
        description=f"{evidence_type} at {timestamp}",
        confidence=1.0,
        related_asset="example.com",
        timestamp=timestamp,
    )


def test_timeline_is_sorted_chronologically():
    """Item 17's worked example: entries are ordered by when they happened, not by id."""
    timeline = Timeline()
    evidence = [
        _evidence("E-003", SECRET, "2026-01-01T13:04:00Z"),
        _evidence("E-001", RECON, "2026-01-01T13:00:00Z"),
        _evidence("E-002", PORT, "2026-01-01T13:01:00Z"),
    ]

    result = timeline.build(evidence)

    assert [entry["id"] for entry in result] == ["E-001", "E-002", "E-003"]


def test_timeline_entries_carry_description_and_asset():
    timeline = Timeline()
    evidence = [_evidence("E-001", RECON, "2026-01-01T13:00:00Z")]

    result = timeline.build(evidence)

    assert result[0]["description"] == f"{RECON} at 2026-01-01T13:00:00Z"
    assert result[0]["related_asset"] == "example.com"


def test_empty_evidence_produces_empty_timeline():
    timeline = Timeline()

    assert timeline.build([]) == []
