import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.secrets.secret_deduplicator import SecretDeduplicator
from models.secret import API_KEY, CONFIDENCE_HIGH, Secret


def _secret(id_, fingerprint, location):
    return Secret(
        id=id_,
        type=API_KEY,
        source="javascript",
        location=location,
        fingerprint=fingerprint,
        confidence=0.9,
        confidence_label=CONFIDENCE_HIGH,
        severity="CRITICAL",
        masked_value="sk-e...6789",
    )


def test_same_fingerprint_collapses_into_one_canonical_secret():
    """Item 5's worked example: the same API key in config.js, .env, and backup.env
    becomes one candidate, not three."""
    deduplicator = SecretDeduplicator()
    secrets = [
        _secret("S-001", "sha256:abc", "config.js:10"),
        _secret("S-002", "sha256:abc", ".env:3"),
        _secret("S-003", "sha256:abc", "backup.env:3"),
    ]

    deduped, duplicate_count = deduplicator.deduplicate(secrets)

    assert len(deduped) == 1
    assert duplicate_count == 2
    assert deduped[0].id == "S-001"


def test_locations_from_duplicates_are_folded_into_the_canonical_entry():
    deduplicator = SecretDeduplicator()
    secrets = [_secret("S-001", "sha256:abc", "config.js:10"), _secret("S-002", "sha256:abc", ".env:3")]

    deduped, _ = deduplicator.deduplicate(secrets)

    assert deduped[0].metadata["locations"] == ["config.js:10", ".env:3"]


def test_different_fingerprints_are_not_merged():
    deduplicator = SecretDeduplicator()
    secrets = [_secret("S-001", "sha256:abc", "config.js:10"), _secret("S-002", "sha256:def", ".env:3")]

    deduped, duplicate_count = deduplicator.deduplicate(secrets)

    assert len(deduped) == 2
    assert duplicate_count == 0


def test_empty_input_returns_empty_output():
    deduplicator = SecretDeduplicator()

    deduped, duplicate_count = deduplicator.deduplicate([])

    assert deduped == []
    assert duplicate_count == 0
