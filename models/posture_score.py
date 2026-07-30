from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class PostureFactor:
    """One weighted contributor to a Security Posture score (Ders 34 item 9) - e.g.
    "Persistent Findings: 12/15". Same shape as models/risk_factor.RiskFactor (which
    breaks down one *finding's* risk score), kept as its own class since these six
    factors are asset/scan-level, not per-finding, and PostureScorer's config
    (config/posture.yaml) is a distinct set of weights from config/risk.yaml's."""

    name: str
    label: str
    points: float
    max_points: float

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "label": self.label, "points": self.points, "max_points": self.max_points}
