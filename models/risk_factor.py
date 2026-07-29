from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class RiskFactor:
    """One weighted contributor to a finding's advanced risk score (Ders 31 items 2/10) -
    e.g. "High severity: 24/30". A score is never a black box: every RiskScore carries
    the full list of these, so the total can always be explained line by line."""

    name: str
    label: str
    points: float
    max_points: float

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label, "points": self.points, "max_points": self.max_points}
