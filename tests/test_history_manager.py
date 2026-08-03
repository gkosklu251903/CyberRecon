import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.history.history_manager import HistoryManager


def _scan_result(score: int, priority: str, severity_summary: dict, findings: list) -> dict:
    return {
        "decision_engine": {
            "overall_score": score,
            "overall_risk": priority,
            "priority_findings": findings,
            "recommendations": ["Do X", "Do Y"],
        },
        "decision_report": {"intelligence": {"summary": severity_summary}},
        "passive_recon": {"summary": {"total_assets": 5}},
    }


def _finding(title: str, category: str = "Header", severity: str = "High", score: int = 60) -> dict:
    return {
        "title": title,
        "category": category,
        "severity": severity,
        "risk": {"score": score, "priority": "HIGH"},
    }


def test_record_creates_and_persists_a_snapshot(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    result = _scan_result(
        78, "High", {"critical": 2, "high": 4, "medium": 5, "low": 1, "info": 0}, [_finding("A")]
    )

    snapshot = manager.record(target="example.com", scan_result=result, scan_id="S1")

    assert snapshot.scan_id == "S1"
    assert snapshot.risk_score == 78
    assert snapshot.risk_priority == "High"
    assert snapshot.severity_counts["Critical"] == 2
    history = manager.get_history("example.com")
    assert len(history) == 1
    assert history[0].scan_id == "S1"


def test_record_auto_generates_scan_id_when_not_given(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    result = _scan_result(50, "Medium", {}, [])
    snapshot = manager.record(target="example.com", scan_result=result)
    assert snapshot.scan_id


def test_compare_not_available_with_fewer_than_two_scans(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    manager.record(target="example.com", scan_result=_scan_result(78, "High", {}, []), scan_id="S1")

    comparison = manager.compare("example.com")
    assert comparison["available"] is False
    assert comparison["scans_recorded"] == 1


def test_compare_available_after_two_scans_with_deltas(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    manager.record(
        target="example.com",
        scan_result=_scan_result(78, "High", {"critical": 2, "high": 4}, [_finding("A"), _finding("B")]),
        scan_id="S1",
    )
    manager.record(
        target="example.com",
        scan_result=_scan_result(61, "Medium", {"critical": 1, "high": 3}, [_finding("A"), _finding("C")]),
        scan_id="S2",
    )

    comparison = manager.compare("example.com")

    assert comparison["available"] is True
    assert comparison["risk_trend"]["previous_score"] == 78
    assert comparison["risk_trend"]["current_score"] == 61
    assert comparison["risk_trend"]["delta"] == -17
    assert comparison["risk_trend"]["trend"] == "IMPROVING"
    assert comparison["new_findings_count"] == 1  # C
    assert comparison["resolved_findings_count"] == 1  # B
    assert comparison["persistent_findings_count"] == 1  # A


def test_record_updates_finding_lifecycles(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    manager.record(
        target="example.com", scan_result=_scan_result(70, "High", {}, [_finding("A")]), scan_id="S1"
    )
    manager.record(
        target="example.com", scan_result=_scan_result(70, "High", {}, [_finding("A")]), scan_id="S2"
    )

    lifecycles = manager.get_lifecycles("example.com")
    assert len(lifecycles) == 1
    assert lifecycles[0].occurrences == 2
    assert lifecycles[0].status == "ACTIVE"


def test_multi_target_histories_are_independent(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    manager.record(target="example.com", scan_result=_scan_result(72, "High", {}, []), scan_id="S1")
    manager.record(target="api.example.com", scan_result=_scan_result(35, "Low", {}, []), scan_id="S1")
    manager.record(target="example.com", scan_result=_scan_result(45, "Medium", {}, []), scan_id="S2")

    assert [s.risk_score for s in manager.get_history("example.com")] == [72, 45]
    assert [s.risk_score for s in manager.get_history("api.example.com")] == [35]


def test_get_history_sorted_by_timestamp(tmp_path):
    manager = HistoryManager(history_dir=tmp_path)
    manager.record(
        target="example.com",
        scan_result=_scan_result(50, "Medium", {}, []),
        scan_id="S1",
        timestamp="2026-07-01T00:00:00+00:00",
    )
    manager.record(
        target="example.com",
        scan_result=_scan_result(40, "Low", {}, []),
        scan_id="S2",
        timestamp="2026-06-01T00:00:00+00:00",
    )

    history = manager.get_history("example.com")
    assert [s.scan_id for s in history] == ["S2", "S1"]
