import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.confidence_engine import ConfidenceEngine
from models.secret import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM

CONFIG = {
    "detection": {"entropy": True, "context_analysis": True, "entropy_threshold": 0.55},
    "confidence": {
        "context_boost": 0.15,
        "entropy_boost": 0.15,
        "source_boost": {"environment_file": 0.10},
        "confidence_bands": [
            {"min": 0.75, "label": CONFIDENCE_HIGH},
            {"min": 0.45, "label": CONFIDENCE_MEDIUM},
            {"min": 0.0, "label": CONFIDENCE_LOW},
        ],
    },
}


def test_bare_match_with_no_boosts_stays_low():
    """Item 9's worked example: a bare `token=abcdef` with no context is LOW confidence."""
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(pattern_strength=0.35, has_context_boost=False, entropy_score=0.2, source="html")

    assert score == 0.35
    assert engine.label_for(score) == CONFIDENCE_LOW


def test_context_boost_raises_confidence():
    """Item 9's worked example: the same weak match preceded by an Authorization/Bearer
    line earns more confidence back."""
    engine = ConfidenceEngine(CONFIG)

    without_context = engine.score(
        pattern_strength=0.35, has_context_boost=False, entropy_score=0.2, source="html"
    )
    with_context = engine.score(
        pattern_strength=0.35, has_context_boost=True, entropy_score=0.2, source="html"
    )

    assert with_context > without_context


def test_entropy_boost_only_applies_above_threshold():
    engine = ConfidenceEngine(CONFIG)

    low_entropy = engine.score(
        pattern_strength=0.5, has_context_boost=False, entropy_score=0.2, source="html"
    )
    high_entropy = engine.score(
        pattern_strength=0.5, has_context_boost=False, entropy_score=0.9, source="html"
    )

    assert high_entropy > low_entropy


def test_source_boost_applies_for_environment_files():
    """Item 11's worked example: the same value in a .env file is a stronger signal."""
    engine = ConfidenceEngine(CONFIG)

    in_html = engine.score(pattern_strength=0.5, has_context_boost=False, entropy_score=0.2, source="html")
    in_env_file = engine.score(
        pattern_strength=0.5, has_context_boost=False, entropy_score=0.2, source="environment_file"
    )

    assert in_env_file > in_html


def test_score_is_capped_at_one():
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(
        pattern_strength=0.9, has_context_boost=True, entropy_score=0.9, source="environment_file"
    )

    assert score <= 1.0


def test_specific_pattern_high_context_and_entropy_is_high_confidence():
    engine = ConfidenceEngine(CONFIG)

    score = engine.score(pattern_strength=0.85, has_context_boost=True, entropy_score=0.9, source="html")

    assert engine.label_for(score) == CONFIDENCE_HIGH
