from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from models.posture_score import PostureFactor


@dataclass
class SecurityPosture:
    """Ders 34 item 11's per-target JSON shape - the single "how healthy is this target"
    verdict, built from Ders 31's risk, Ders 32's history, and Ders 33's correlation
    without recomputing any of them. One instance per scanned target, built by
    core/posture/posture_engine.SecurityPostureEngine."""

    target: str
    score: int
    grade: str
    risk: str
    trend: str
    decision_priority: str
    breakdown: List[PostureFactor] = field(default_factory=list)
    categories: Dict[str, int] = field(default_factory=dict)
    severity_counts: Dict[str, int] = field(default_factory=dict)
    lifecycle_counts: Dict[str, int] = field(default_factory=dict)
    priority_recommendations: List[str] = field(default_factory=list)
    attack_surface: Dict[str, Any] = field(default_factory=dict)
    vulnerabilities: Dict[str, Any] = field(default_factory=dict)
    secrets: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "security_posture": {
                "score": self.score,
                "grade": self.grade,
                "risk": self.risk,
                "trend": self.trend,
                "decision_priority": self.decision_priority,
            },
            "findings": dict(self.severity_counts),
            "lifecycle": dict(self.lifecycle_counts),
            "breakdown": [factor.to_dict() for factor in self.breakdown],
            "categories": dict(self.categories),
            "priority_recommendations": list(self.priority_recommendations),
            "attack_surface": dict(self.attack_surface),
            "vulnerabilities": dict(self.vulnerabilities),
            "secrets": dict(self.secrets),
        }
