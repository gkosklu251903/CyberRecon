import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.history.finding_comparator import FindingComparator, fingerprint
from models.finding_lifecycle import STATUS_ACTIVE, STATUS_NEW, STATUS_PERSISTENT, STATUS_RESOLVED


def _finding(title: str, category: str = "Header", severity: str = "High") -> dict:
    return {"title": title, "category": category, "severity": severity}


def test_fingerprint_stable_for_same_category_and_title():
    assert fingerprint(_finding("X-Frame-Options")) == fingerprint(_finding("X-Frame-Options"))


def test_fingerprint_differs_for_different_title():
    assert fingerprint(_finding("X-Frame-Options")) != fingerprint(_finding("CSP"))


def test_fingerprint_differs_for_different_category():
    assert fingerprint(_finding("X", category="Header")) != fingerprint(_finding("X", category="API"))


def test_compare_detects_new_resolved_persistent():
    previous = [_finding("A"), _finding("B"), _finding("C")]
    current = [_finding("A"), _finding("C"), _finding("D")]

    result = FindingComparator().compare(previous, current)

    assert {f["title"] for f in result["new_findings"]} == {"D"}
    assert {f["title"] for f in result["resolved_findings"]} == {"B"}
    assert {f["title"] for f in result["persistent_findings"]} == {"A", "C"}


def test_compare_severity_delta():
    previous = [_finding("A", severity="Critical"), _finding("B", severity="High")]
    current = [_finding("A", severity="Critical")]

    result = FindingComparator().compare(previous, current)

    assert result["severity_delta"]["Critical"] == 0
    assert result["severity_delta"]["High"] == -1


def test_update_lifecycles_first_occurrence_is_new(tmp_path):
    comparator = FindingComparator(history_dir=tmp_path)
    lifecycles = comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S1")

    assert len(lifecycles) == 1
    assert lifecycles[0].status == STATUS_NEW
    assert lifecycles[0].occurrences == 1


def test_update_lifecycles_second_occurrence_is_active(tmp_path):
    comparator = FindingComparator(history_dir=tmp_path)
    comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S1")
    lifecycles = comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S2")

    assert lifecycles[0].status == STATUS_ACTIVE
    assert lifecycles[0].occurrences == 2


def test_update_lifecycles_third_occurrence_is_persistent(tmp_path):
    comparator = FindingComparator(history_dir=tmp_path)
    comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S1")
    comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S2")
    lifecycles = comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S3")

    assert lifecycles[0].status == STATUS_PERSISTENT
    assert lifecycles[0].occurrences == 3
    assert lifecycles[0].scan_ids == ["S1", "S2", "S3"]


def test_update_lifecycles_missing_finding_becomes_resolved(tmp_path):
    comparator = FindingComparator(history_dir=tmp_path)
    comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S1")
    lifecycles = comparator.update_lifecycles("example.com", [], scan_id="S2")

    assert len(lifecycles) == 1
    assert lifecycles[0].status == STATUS_RESOLVED


def test_lifecycles_are_scoped_per_target(tmp_path):
    comparator = FindingComparator(history_dir=tmp_path)
    comparator.update_lifecycles("example.com", [_finding("A")], scan_id="S1")
    comparator.update_lifecycles("example.org", [_finding("A")], scan_id="S1")

    assert len(comparator.get_lifecycles("example.com")) == 1
    assert len(comparator.get_lifecycles("example.org")) == 1
    assert comparator.get_lifecycles("example.com")[0].occurrences == 1
