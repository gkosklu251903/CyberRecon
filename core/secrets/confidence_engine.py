from __future__ import annotations

from typing import Any, Dict, Optional

from core.secrets.secret_masker import load_secrets_config
from models.secret import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM

DEFAULT_CONTEXT_BOOST = 0.15
DEFAULT_ENTROPY_BOOST = 0.15
DEFAULT_SOURCE_BOOST = {"environment_file": 0.10, "config": 0.08, "header": 0.05}
DEFAULT_ENTROPY_THRESHOLD = 0.55
DEFAULT_BANDS = [
    {"min": 0.75, "label": CONFIDENCE_HIGH},
    {"min": 0.45, "label": CONFIDENCE_MEDIUM},
    {"min": 0.0, "label": CONFIDENCE_LOW},
]


class ConfidenceEngine:
    """Ders 40 item 9/10/16: combines Pattern strength + Context + Entropy + Source into
    one 0-1 confidence score - deliberately never CVSS/severity (item 17 keeps those
    separate). A bare `token=abcdef` starts from a low pattern-strength score; the same
    match preceded by an "Authorization:" line, or found inside a .env file, earns
    confidence back through context/source - it never becomes certain, only more or less
    likely."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_secrets_config()
        confidence_config = self.config.get("confidence", {})
        self.context_boost: float = confidence_config.get("context_boost", DEFAULT_CONTEXT_BOOST)
        self.entropy_boost: float = confidence_config.get("entropy_boost", DEFAULT_ENTROPY_BOOST)
        self.source_boost: Dict[str, float] = confidence_config.get("source_boost", DEFAULT_SOURCE_BOOST)
        self.bands = confidence_config.get("confidence_bands", DEFAULT_BANDS)

        detection_config = self.config.get("detection", {})
        self.entropy_threshold: float = detection_config.get("entropy_threshold", DEFAULT_ENTROPY_THRESHOLD)
        self.entropy_enabled: bool = detection_config.get("entropy", True)
        self.context_enabled: bool = detection_config.get("context_analysis", True)

    def score(
        self, pattern_strength: float, has_context_boost: bool, entropy_score: float, source: str
    ) -> float:
        total = pattern_strength
        if self.context_enabled and has_context_boost:
            total += self.context_boost
        if self.entropy_enabled and entropy_score >= self.entropy_threshold:
            total += self.entropy_boost
        total += self.source_boost.get(source, 0.0)
        return max(0.0, min(1.0, total))

    def label_for(self, confidence: float) -> str:
        for band in self.bands:
            if confidence >= band["min"]:
                return band["label"]
        return self.bands[-1]["label"]
