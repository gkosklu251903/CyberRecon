import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.posture.posture_scorer import PostureScorer

CONFIG = {
    "weights": {"risk": 25, "critical": 20, "persistence": 15, "exposure": 15, "correlation": 10, "trend": 15}
}


def test_perfect_inputs_score_100():
    scorer = PostureScorer(config=CONFIG)

    score, factors = scorer.score(
        weighted_severity_ratio=0.0,
        critical_impact_ratio=0.0,
        persistence_penalty_ratio=0.0,
        exposure_ratio=0.0,
        correlation_ratio=0.0,
        trend_percent=100,
    )

    assert score == 100
    assert {f.max_points for f in factors} == {25, 20, 15, 15, 10, 15}


def test_worst_inputs_score_0():
    scorer = PostureScorer(config=CONFIG)

    score, _ = scorer.score(
        weighted_severity_ratio=1.0,
        critical_impact_ratio=1.0,
        persistence_penalty_ratio=1.0,
        exposure_ratio=1.0,
        correlation_ratio=1.0,
        trend_percent=0,
    )

    assert score == 0


def test_worked_example_breakdown_sums_to_72():
    """Ders 34 item 9's worked example: Risk 18/25, Critical 20/20, Persistence 12/15,
    Exposure 8/15, Correlation 7/10, Trend 7/15 = 72/100."""
    scorer = PostureScorer(config=CONFIG)

    score, factors = scorer.score(
        weighted_severity_ratio=1 - 18 / 25,
        critical_impact_ratio=0.0,
        persistence_penalty_ratio=1 - 12 / 15,
        exposure_ratio=1 - 8 / 15,
        correlation_ratio=1 - 7 / 10,
        trend_percent=round(7 / 15 * 100),
    )

    points_by_name = {f.name: f.points for f in factors}
    assert points_by_name["risk"] == 18
    assert points_by_name["critical"] == 20
    assert points_by_name["persistence"] == 12
    assert points_by_name["exposure"] == 8
    assert points_by_name["correlation"] == 7
    assert score == 72


def test_score_never_exceeds_100_even_with_bad_config():
    scorer = PostureScorer(config={"weights": {"risk": 200}})

    score, _ = scorer.score(0.0, 0.0, 0.0, 0.0, 0.0, 100)

    assert score == 100
