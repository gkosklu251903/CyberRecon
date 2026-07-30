import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.secret_classifier import SecretClassifier
from models.secret import API_KEY, CONFIDENCE_HIGH, CONFIDENCE_LOW, GENERIC_SECRET

CONFIG = {
    "severity_by_type": {"API_KEY": "CRITICAL", "GENERIC_SECRET": "LOW", "PASSWORD": "HIGH"},
    "severity_downgrade_on_low_confidence": True,
}


def test_hash_algorithm_guess_is_length_based_and_never_certain():
    """Item 19's rule: a 64-char hex string is reported as SHA-256-like, never asserted
    to definitely be SHA-256."""
    classifier = SecretClassifier(CONFIG)

    assert classifier.hash_algorithm_guess("a" * 32) == "MD5-like"
    assert classifier.hash_algorithm_guess("a" * 40) == "SHA-1-like"
    assert classifier.hash_algorithm_guess("a" * 64) == "SHA-256-like"
    assert classifier.hash_algorithm_guess("a" * 128) == "SHA-512-like"


def test_hash_algorithm_guess_returns_none_for_non_hex_or_unknown_length():
    classifier = SecretClassifier(CONFIG)

    assert classifier.hash_algorithm_guess("not-hex-at-all") is None
    assert classifier.hash_algorithm_guess("a" * 20) is None


def test_severity_for_high_confidence_uses_the_type_baseline():
    """Item 17's worked example: API_KEY + HIGH confidence -> CRITICAL severity."""
    classifier = SecretClassifier(CONFIG)

    assert classifier.severity_for(API_KEY, CONFIDENCE_HIGH) == "CRITICAL"


def test_severity_for_low_confidence_is_downgraded_one_tier():
    classifier = SecretClassifier(CONFIG)

    assert classifier.severity_for(API_KEY, CONFIDENCE_LOW) == "HIGH"


def test_generic_secret_low_confidence_stays_low():
    """Item 17's worked example: Generic Token + LOW confidence -> LOW severity (already
    at the floor, nothing left to downgrade to)."""
    classifier = SecretClassifier(CONFIG)

    assert classifier.severity_for(GENERIC_SECRET, CONFIDENCE_LOW) == "LOW"
