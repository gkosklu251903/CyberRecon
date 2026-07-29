from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class OwaspMapping:
    """A single Finding -> OWASP Top 10 category mapping, with evidence tracking
    (Ders 24 item 6): not just *which* category, but *why*."""

    finding_type: str
    category_id: str
    category_name: str
    confidence: float
    confidence_label: str
    evidence: str
    source: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_type": self.finding_type,
            "category_id": self.category_id,
            "category_name": self.category_name,
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
            "evidence": self.evidence,
            "source": self.source,
        }
