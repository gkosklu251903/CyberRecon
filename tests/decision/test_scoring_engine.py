import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.decision.scoring_engine import ScoringEngine


def test_default_weights_match_ders_43_item_7_worked_example():
    """90*0.4 + 100*0.2 + 80*0.2 + 90*0.2 = 90, exactly item 7's worked example."""
    engine = ScoringEngine()
    assert engine.score(risk=90, exposure=100, confidence=80, criticality=90) == 90


def test_score_is_clamped_to_0_100():
    engine = ScoringEngine()
    assert engine.score(risk=1000, exposure=1000, confidence=1000, criticality=1000) == 100
    assert engine.score(risk=-50, exposure=0, confidence=0, criticality=0) == 0


def test_custom_weights_from_config_change_the_score():
    engine = ScoringEngine(
        {"scoring": {"weights": {"risk": 1.0, "exposure": 0.0, "confidence": 0.0, "criticality": 0.0}}}
    )
    assert engine.score(risk=77, exposure=100, confidence=100, criticality=100) == 77


def test_breakdown_sums_to_the_same_score():
    engine = ScoringEngine()
    parts = engine.breakdown(risk=90, exposure=100, confidence=80, criticality=90)
    assert round(sum(parts.values())) == engine.score(risk=90, exposure=100, confidence=80, criticality=90)
