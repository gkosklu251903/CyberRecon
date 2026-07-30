from __future__ import annotations

import hashlib


def compute(raw_value: str, algorithm: str = "sha256") -> str:
    """Item 5/15 - a hash of the secret's raw value, never the value itself. The same
    secret found in config.js, .env, and backup.env all produce the same fingerprint, so
    core/secrets/secret_deduplicator.py can recognize them as one candidate instead of
    three unrelated findings - without ever needing to compare or store the raw values."""
    digest = hashlib.new(algorithm, raw_value.encode("utf-8")).hexdigest()
    return f"{algorithm}:{digest}"
