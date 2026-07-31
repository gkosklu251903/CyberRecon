import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.confidence_engine import ConfidenceEngine
from models.privilege_indicator import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM

CONFIG = {
    "confidence": {
        "direct_evidence_and_known_risk": 0.90,
        "direct_evidence_only": 0.65,
        "inferred_evidence": 0.35,
        "confidence_bands": [
            {"min": 0.75, "label": CONFIDENCE_HIGH},
            {"min": 0.45, "label": CONFIDENCE_MEDIUM},
            {"min": 0.0, "label": CONFIDENCE_LOW},
        ],
    }
}


def test_direct_evidence_and_known_risk_is_high():
    """Item 17's worked example: direct permission evidence + a known risky
    configuration -> HIGH."""
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(is_direct_evidence=True, matched_known_risk=True)

    assert score == 0.90
    assert engine.label_for(score) == CONFIDENCE_HIGH


def test_direct_evidence_alone_is_medium():
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(is_direct_evidence=True, matched_known_risk=False)

    assert score == 0.65
    assert engine.label_for(score) == CONFIDENCE_MEDIUM


def test_inferred_evidence_is_low():
    """Item 17's worked example: "Potentially interesting file" (no direct evidence) ->
    LOW."""
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(is_direct_evidence=False, matched_known_risk=False)

    assert score == 0.35
    assert engine.label_for(score) == CONFIDENCE_LOW


def test_inferred_evidence_with_known_risk_still_requires_direct_evidence():
    """Confidence needs *direct* evidence to reach HIGH - a known-risky pattern matched
    against only inferred evidence is still LOW, never upgraded."""
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(is_direct_evidence=False, matched_known_risk=True)

    assert score == 0.35
