import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.flag_classifier import FlagClassifier
from core.ctf.flag_detector import FlagDetector
from models.evidence import CONFIDENCE_HIGH, CONFIDENCE_MEDIUM

CONFIG = {
    "flags": {
        "confidence": {
            "bracketed_pattern": 0.95,
            "loose_pattern": 0.55,
            "confidence_bands": [
                {"min": 0.75, "label": CONFIDENCE_HIGH},
                {"min": 0.45, "label": CONFIDENCE_MEDIUM},
                {"min": 0.0, "label": "LOW"},
            ],
        },
        "masking": {"enabled": True, "visible_prefix": 4, "visible_suffix": 4},
    },
    "evidence": {"fingerprint_algorithm": "sha256"},
}


def test_bracketed_pattern_is_high_confidence():
    """Item 8's worked example: a FLAG{...}-shaped match is HIGH confidence."""
    classifier = FlagClassifier(CONFIG)

    confidence = classifier.confidence_for("bracketed")

    assert classifier.label_for(confidence) == CONFIDENCE_HIGH


def test_loose_pattern_is_medium_confidence():
    """Item 9's worked example: a loose flag=value assignment is only MEDIUM."""
    classifier = FlagClassifier(CONFIG)

    confidence = classifier.confidence_for("loose")

    assert classifier.label_for(confidence) == CONFIDENCE_MEDIUM


def test_mask_preserves_brace_structure_but_hides_the_inner_value():
    """Item 7's worked example: FLAG{secret_example_123} never shows its full contents."""
    classifier = FlagClassifier(CONFIG)

    masked = classifier.mask("FLAG{secret_example_123}")

    assert masked.startswith("FLAG{")
    assert masked.endswith("}")
    assert "secret_example_123" not in masked


def test_mask_disabled_returns_fully_redacted():
    classifier = FlagClassifier({**CONFIG, "flags": {**CONFIG["flags"], "masking": {"enabled": False}}})

    assert classifier.mask("FLAG{secret_example_123}") == "********"


def test_build_flag_evidence_never_carries_the_raw_value():
    detector = FlagDetector(
        {"flags": {"enabled": True, "patterns": [r"FLAG\{[^}]{1,200}\}"], "loose_pattern": r"$^"}}
    )
    classifier = FlagClassifier(CONFIG)
    candidates = detector.detect({"html": "FLAG{secret_example_123}"})

    flags = classifier.build_flag_evidence("lab.local", candidates)

    assert len(flags) == 1
    assert flags[0].status == "POTENTIAL"
    assert "secret_example_123" not in flags[0].masked_value
    assert flags[0].fingerprint.startswith("sha256:")


def test_build_flag_evidence_ids_are_sequential():
    detector = FlagDetector(
        {"flags": {"enabled": True, "patterns": [r"FLAG\{[^}]{1,200}\}"], "loose_pattern": r"$^"}}
    )
    classifier = FlagClassifier(CONFIG)
    candidates = detector.detect({"html": "FLAG{one} then FLAG{two}"})

    flags = classifier.build_flag_evidence("lab.local", candidates)

    assert [flag.id for flag in flags] == ["F-001", "F-002"]
