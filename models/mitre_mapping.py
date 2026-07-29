from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class MitreMapping:
    """A single Finding -> MITRE ATT&CK Technique mapping (Ders 23 item 9's JSON shape)."""

    finding_type: str
    tactic: str
    technique_id: str
    technique: str
    confidence: float
    confidence_label: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_type": self.finding_type,
            "tactic": self.tactic,
            "technique_id": self.technique_id,
            "technique": self.technique,
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
        }
