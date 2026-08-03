import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.posture.posture_aggregator import PostureAggregator
from core.posture.posture_grader import PostureGrader
from models.security_posture import SecurityPosture

GRADER_CONFIG = {
    "grading": [
        {"min": 90, "grade": "A"},
        {"min": 80, "grade": "B"},
        {"min": 70, "grade": "C"},
        {"min": 60, "grade": "D"},
        {"min": 0, "grade": "F"},
    ],
    "risk_bands": [
        {"min": 80, "risk": "LOW"},
        {"min": 60, "risk": "MEDIUM"},
        {"min": 40, "risk": "HIGH"},
        {"min": 0, "risk": "CRITICAL"},
    ],
}


def _posture(target, score, grade):
    return SecurityPosture(
        target=target, score=score, grade=grade, risk="MEDIUM", trend="STABLE", decision_priority="MEDIUM"
    )


def test_aggregate_averages_multi_target_scores(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))
    postures = [
        _posture("example.com", 82, "B"),
        _posture("api.example.com", 61, "D"),
        _posture("admin.example.com", 43, "F"),
    ]

    result = aggregator.aggregate(postures)

    assert [t["target"] for t in result["targets"]] == ["example.com", "api.example.com", "admin.example.com"]
    assert result["overall"]["score"] == round((82 + 61 + 43) / 3)
    assert result["overall"]["targets_scored"] == 3


def test_aggregate_empty_is_honest_not_fabricated(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))

    result = aggregator.aggregate([])

    assert result["overall"]["targets_scored"] == 0
    assert result["targets"] == []


def test_aggregate_scores_matches_aggregate_for_dict_entries(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))
    entries = [
        {"target": "example.com", "score": 82, "grade": "B"},
        {"target": "api.example.com", "score": 61, "grade": "D"},
    ]

    result = aggregator.aggregate_scores(entries)

    assert result["overall"]["score"] == round((82 + 61) / 2)
    assert result["overall"]["grade"] == PostureGrader(config=GRADER_CONFIG).grade_for(round((82 + 61) / 2))


def test_record_snapshot_and_get_snapshots_roundtrip(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))

    aggregator.record_snapshot(scan_id="S1", target="example.com", score=64, grade="D")
    aggregator.record_snapshot(scan_id="S2", target="example.com", score=78, grade="C")
    aggregator.record_snapshot(scan_id="S3", target="other.com", score=10, grade="F")

    snapshots = aggregator.get_snapshots("example.com")

    assert [s.scan_id for s in snapshots] == ["S1", "S2"]
    assert [s.score for s in snapshots] == [64, 78]


def test_posture_trend_reuses_ders32_trend_analyzer(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))
    aggregator.record_snapshot(scan_id="S1", target="example.com", score=64, grade="D")
    aggregator.record_snapshot(scan_id="S2", target="example.com", score=78, grade="C")

    trend = aggregator.posture_trend("example.com")

    assert trend.current_score == 78
    assert trend.previous_score == 64
    assert trend.trend == "IMPROVING"


def test_posture_trend_with_no_history_is_stable(tmp_path):
    aggregator = PostureAggregator(history_dir=tmp_path, grader=PostureGrader(config=GRADER_CONFIG))

    trend = aggregator.posture_trend("never-scanned.com")

    assert trend.current_score == 0
    assert trend.history == []
