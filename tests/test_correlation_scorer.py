import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.correlation.correlation_scorer import CorrelationScorer
from models.asset_relationship import AssetRelationship

CONFIG = {
    "score_points": {
        "SAME_ASSET": 30,
        "SAME_TECHNOLOGY": 15,
        "SAME_ENDPOINT": 20,
        "SAME_SERVICE": 15,
        "SAME_CATEGORY": 10,
        "RELATED_FINDING": 15,
        "HISTORICAL": 10,
        "DEPENDENCY": 10,
    },
    "combine_weights": {"finding_risk": 40, "correlation": 25, "historical": 15, "asset_criticality": 20},
    "historical_status_percent": {"NEW": 0, "ACTIVE": 50, "PERSISTENT": 100, "RESOLVED": 0},
    "priority_bands": [
        {"max": 19, "priority": "INFO"},
        {"max": 39, "priority": "LOW"},
        {"max": 59, "priority": "MEDIUM"},
        {"max": 79, "priority": "HIGH"},
        {"max": 100, "priority": "CRITICAL"},
    ],
}


def _relationship(correlation_type):
    return AssetRelationship(
        type=correlation_type, label=correlation_type, confidence=0.9, weight=0.8, finding_titles=["A", "B"]
    )


def test_correlation_score_sums_worked_example_from_ders():
    scorer = CorrelationScorer(config=CONFIG)
    correlations = [
        _relationship("SAME_ASSET"),
        _relationship("SAME_TECHNOLOGY"),
        _relationship("SAME_ENDPOINT"),
        _relationship("HISTORICAL"),
        _relationship("SAME_CATEGORY"),
    ]

    assert scorer.correlation_score(correlations) == 85


def test_correlation_score_counts_each_type_once():
    scorer = CorrelationScorer(config=CONFIG)
    correlations = [_relationship("SAME_ASSET"), _relationship("SAME_ASSET")]

    assert scorer.correlation_score(correlations) == 30


def test_correlation_score_capped_at_100():
    scorer = CorrelationScorer(config=CONFIG)
    correlations = [_relationship(t) for t in CONFIG["score_points"]]

    assert scorer.correlation_score(correlations) == 100


def test_historical_percent_for_status():
    scorer = CorrelationScorer(config=CONFIG)

    assert scorer.historical_percent_for_status("PERSISTENT") == 100
    assert scorer.historical_percent_for_status("ACTIVE") == 50
    assert scorer.historical_percent_for_status(None) == 0
    assert scorer.historical_percent_for_status("NEW") == 0


def test_combine_weights_every_factor():
    scorer = CorrelationScorer(config=CONFIG)

    # Every factor maxed out -> full 100.
    assert (
        scorer.combine(
            finding_risk_score=100, correlation_score=100, historical_percent=100, asset_criticality_ratio=1.0
        )
        == 100
    )
    # Every factor at zero -> 0.
    assert (
        scorer.combine(
            finding_risk_score=0, correlation_score=0, historical_percent=0, asset_criticality_ratio=0.0
        )
        == 0
    )


def test_combine_only_finding_risk_contributes_its_own_weight():
    scorer = CorrelationScorer(config=CONFIG)

    score = scorer.combine(
        finding_risk_score=100, correlation_score=0, historical_percent=0, asset_criticality_ratio=0.0
    )

    assert score == 40


def test_priority_bands():
    scorer = CorrelationScorer(config=CONFIG)

    assert scorer.priority_for(10) == "INFO"
    assert scorer.priority_for(50) == "MEDIUM"
    assert scorer.priority_for(85) == "CRITICAL"
