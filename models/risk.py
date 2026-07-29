from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from models.risk_factor import RiskFactor

# Project-internal 0-100 priority bands (Ders 31 item 1) - deliberately not CVSS, not any
# compliance framework's scale, just this codebase's own model for ranking findings.
PRIORITY_INFO = "INFO"
PRIORITY_LOW = "LOW"
PRIORITY_MEDIUM = "MEDIUM"
PRIORITY_HIGH = "HIGH"
PRIORITY_CRITICAL = "CRITICAL"


@dataclass
class RiskScore:
    """The full advanced-risk verdict for one finding (Ders 31 items 9/10): not just a
    number, but the weighted breakdown and a plain-language explanation of what drove it
    there."""

    score: int
    priority: str
    factors: List[RiskFactor] = field(default_factory=list)
    explanation: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "max_score": sum(factor.max_points for factor in self.factors) or 100,
            "priority": self.priority,
            "breakdown": [factor.to_dict() for factor in self.factors],
            "explanation": list(self.explanation),
        }
