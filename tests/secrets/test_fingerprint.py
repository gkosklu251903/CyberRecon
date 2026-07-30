import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets import secret_fingerprint


def test_same_value_produces_same_fingerprint():
    """Item 5's worked example: the same API key in config.js, .env, and backup.env must
    fingerprint identically so they can be recognized as one candidate."""
    a = secret_fingerprint.compute("sk-example-secret-123456789")
    b = secret_fingerprint.compute("sk-example-secret-123456789")

    assert a == b


def test_different_values_produce_different_fingerprints():
    a = secret_fingerprint.compute("sk-example-secret-123456789")
    b = secret_fingerprint.compute("sk-example-secret-987654321")

    assert a != b


def test_fingerprint_is_prefixed_with_algorithm():
    fingerprint = secret_fingerprint.compute("some-value", algorithm="sha256")

    assert fingerprint.startswith("sha256:")


def test_fingerprint_never_contains_the_raw_value():
    """Item 15 - the fingerprint is a hash, never a reversible encoding of the secret."""
    raw_value = "sk-example-secret-123456789"
    fingerprint = secret_fingerprint.compute(raw_value)

    assert raw_value not in fingerprint
