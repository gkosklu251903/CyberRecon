from __future__ import annotations

from typing import List, Tuple

from models.secret import Secret


class SecretDeduplicator:
    """Ders 40 item 5/15: the same secret found in config.js, .env, and backup.env
    shares one fingerprint and becomes one Secret candidate - not three "Secret A / Secret
    A / Secret A" rows. The first occurrence stays the canonical entry; every later
    occurrence's location is folded into `metadata["locations"]` instead of producing a
    second row."""

    def deduplicate(self, secrets: List[Secret]) -> Tuple[List[Secret], int]:
        canonical_by_fingerprint: dict = {}
        ordered: List[Secret] = []
        duplicate_count = 0

        for secret in secrets:
            canonical = canonical_by_fingerprint.get(secret.fingerprint)
            if canonical is None:
                secret.metadata.setdefault("locations", [secret.location])
                canonical_by_fingerprint[secret.fingerprint] = secret
                ordered.append(secret)
                continue

            duplicate_count += 1
            locations = canonical.metadata.setdefault("locations", [canonical.location])
            if secret.location not in locations:
                locations.append(secret.location)

        return ordered, duplicate_count
