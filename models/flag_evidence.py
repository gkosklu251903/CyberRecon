from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from models.evidence import CONFIDENCE_HIGH, CONFIDENCE_LEVELS, CONFIDENCE_LOW, CONFIDENCE_MEDIUM

# Item 5's rule: CyberRecon never searches the filesystem/process list for a flag itself -
# it only classifies flag-*shaped* strings already present in evidence it collected for
# other reasons (HTTP responses, files, etc). Status stays POTENTIAL forever for the same
# reason models/vulnerability.py and models/secret.py never emit a "confirmed" status
# automatically.
STATUS_POTENTIAL = "POTENTIAL"

__all__ = [
    "STATUS_POTENTIAL",
    "CONFIDENCE_LOW",
    "CONFIDENCE_MEDIUM",
    "CONFIDENCE_HIGH",
    "CONFIDENCE_LEVELS",
    "FlagEvidence",
]


@dataclass
class FlagEvidence:
    """Item 8's FlagEvidence model. `masked_value` is the only representation of the flag
    text this object ever carries (item 7) - the raw match lives nowhere past
    core/ctf/flag_detector.py's in-memory candidate, the same "never logged, never fully
    displayed" discipline models/secret.Secret already follows."""

    id: str
    target: str
    asset: str
    source: str
    location: str
    pattern: str
    confidence: float
    masked_value: str
    fingerprint: str
    confidence_label: str = CONFIDENCE_MEDIUM
    status: str = STATUS_POTENTIAL
    timestamp: str = ""

    def __post_init__(self) -> None:
        if self.confidence_label not in CONFIDENCE_LEVELS:
            raise ValueError(f"Unknown confidence label: {self.confidence_label!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "asset": self.asset,
            "source": self.source,
            "location": self.location,
            "pattern": self.pattern,
            "confidence": round(self.confidence, 2),
            "confidence_label": self.confidence_label,
            "masked_value": self.masked_value,
            "fingerprint": self.fingerprint,
            "status": self.status,
            "timestamp": self.timestamp,
        }
