import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.secret_detector import SecretDetector, shannon_entropy
from models.secret import (
    API_KEY,
    HASH,
    JWT,
    PASSWORD,
    PRIVATE_KEY,
    SOURCE_HEADER,
    SOURCE_HTML,
    SOURCE_JAVASCRIPT,
)

CONFIG = {
    "detection": {
        "entropy": True,
        "context_analysis": True,
        "entropy_threshold": 0.55,
        "context_keywords": ["authorization", "bearer", "api_key", "password", ".env"],
        "max_js_files": 15,
    },
    "confidence": {"pattern_strength": {"specific": 0.85, "structural": 0.70, "generic": 0.35}},
}


def test_entropy_of_repeated_characters_is_zero():
    """Item 10's worked example: "aaaaaaaaaaaa" has (near) zero entropy."""
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0


def test_entropy_of_random_looking_string_is_higher():
    assert shannon_entropy("a8F!k2Lx9Qp7Zr") > shannon_entropy("aaaaaaaaaaaaaa")


def test_detects_api_key_assignment_in_html():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": 'API_KEY="sk-example-secret-123456789"'})

    assert any(candidate.type == API_KEY for candidate in candidates)


def test_ignores_unrelated_key_value_pairs():
    """Item 8's worked example: `theme=dark` is a key=value pair but not a secret."""
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": "theme=dark\nlayout=grid\n"})

    assert candidates == []


def test_ignores_placeholder_values():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": 'api_key="your_api_key_here"'})

    assert candidates == []


def test_detects_jwt_like_token_in_javascript_with_its_location():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect(
        {"javascript": {"app.js": 'const t = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dQw4w9WgXcQ_abc123";'}}
    )

    jwt_candidates = [c for c in candidates if c.type == JWT]
    assert len(jwt_candidates) == 1
    assert jwt_candidates[0].source == SOURCE_JAVASCRIPT
    assert jwt_candidates[0].location == "app.js:1"


def test_detects_private_key_block_spanning_multiple_lines():
    detector = SecretDetector(CONFIG)
    evidence = {
        "html": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----"
    }

    candidates, _ = detector.detect(evidence)

    assert any(candidate.type == PRIVATE_KEY for candidate in candidates)


def test_detects_hash_like_value():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": "checksum: " + "a" * 64})

    hash_candidates = [c for c in candidates if c.type == HASH]
    assert len(hash_candidates) == 1


def test_header_source_is_scanned():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"headers": {"X-Auth-Token": "abcdefgh12345678ijklmnop"}})

    assert any(candidate.source == SOURCE_HEADER for candidate in candidates)


def test_context_boost_true_when_authorization_keyword_nearby():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": 'Authorization:\ntoken="abcdefghij0123456789"'})

    assert len(candidates) == 1
    assert candidates[0].has_context_boost is True


def test_credential_pair_detected_when_username_and_password_are_adjacent():
    """Item 23's worked example: username=admin followed by password=... becomes a
    Credential Pair candidate."""
    detector = SecretDetector(CONFIG)

    _, credentials = detector.detect({"html": "username=admin\npassword=SuperSecretPass1\n"})

    assert len(credentials) == 1
    assert credentials[0].username == "admin"
    assert credentials[0].secret_type == PASSWORD


def test_username_alone_never_becomes_a_credential_pair():
    """Item 3's rule: `username=admin` alone is never a Credential Pair."""
    detector = SecretDetector(CONFIG)

    candidates, credentials = detector.detect({"html": "username=admin\n"})

    assert credentials == []
    assert candidates == []


def test_overlapping_matches_are_not_double_counted():
    """A specific pattern (JWT) claims its span so a lower-priority generic pattern never
    re-captures the same text as a second, weaker candidate."""
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect(
        {"html": 'token="eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.dQw4w9WgXcQ_abc123"'}
    )

    assert len(candidates) == 1
    assert candidates[0].type == JWT


def test_html_evidence_key_is_scanned_as_html_source():
    detector = SecretDetector(CONFIG)

    candidates, _ = detector.detect({"html": 'api_key="sk-example-secret-123456789"'})

    assert candidates[0].source == SOURCE_HTML
