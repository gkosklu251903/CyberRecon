from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

# Standardized correlation types (Ders 33 item 6) - the vocabulary
# core/correlation/correlation_engine.py detects and core/correlation/correlation_rules.py
# assigns a weight/confidence to. Kept as a tuple (not an enum) to match this codebase's
# existing style for fixed vocabularies (see models/finding_lifecycle.py's STATUS_* consts).
SAME_ASSET = "SAME_ASSET"
RELATED_FINDING = "RELATED_FINDING"
SAME_TECHNOLOGY = "SAME_TECHNOLOGY"
SAME_ENDPOINT = "SAME_ENDPOINT"
SAME_SERVICE = "SAME_SERVICE"
SAME_CATEGORY = "SAME_CATEGORY"
HISTORICAL = "HISTORICAL"
DEPENDENCY = "DEPENDENCY"

CORRELATION_TYPES = (
    SAME_ASSET,
    RELATED_FINDING,
    SAME_TECHNOLOGY,
    SAME_ENDPOINT,
    SAME_SERVICE,
    SAME_CATEGORY,
    HISTORICAL,
    DEPENDENCY,
)


@dataclass
class AssetRelationship:
    """One correlation edge between two or more findings (Ders 33 items 6/7) - e.g. "these
    two findings share the same underlying technology." `finding_titles` ties this back to
    real findings from the scan, the same pattern models/correlation.py already uses for
    Ders 31's condition-chain correlations, rather than just restating the rule that fired.
    `confidence` is how certain the relationship is (a shared asset is a fact, a shared
    technology guess is not); `weight` is how much this relationship type should count
    toward the correlation score (Ders 33 item 8's YAML-configured per-type weight)."""

    type: str
    label: str
    confidence: float
    weight: float
    finding_titles: List[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.type not in CORRELATION_TYPES:
            raise ValueError(f"Unknown correlation type: {self.type!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "label": self.label,
            "confidence": self.confidence,
            "weight": self.weight,
            "finding_titles": list(self.finding_titles),
        }
