from __future__ import annotations

from typing import Tuple

from core.confidence_engine import ConfidenceEngine

# Confidence scales with the number of *independent* sources that agree an asset is real
# (Ders 28 item 6) - one source is a plausible sighting, three is corroborated evidence.
SOURCE_COUNT_CONFIDENCE = {1: 0.5, 2: 0.75}
MAX_CONFIDENCE = 0.9


class AssetConfidenceCalculator:
    """Turns "how many independent sources reported this asset" into the same 0-1
    confidence scale + label used everywhere else in the pipeline
    (core/confidence_engine.py), so a passive_recon confidence reads the same as an
    OWASP/MITRE mapping confidence."""

    def score(self, source_count: int) -> Tuple[float, str]:
        confidence = SOURCE_COUNT_CONFIDENCE.get(source_count, MAX_CONFIDENCE if source_count >= 3 else 0.0)
        return confidence, ConfidenceEngine.label_for_ratio(confidence)
