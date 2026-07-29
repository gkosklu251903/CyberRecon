from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

TREND_IMPROVING = "IMPROVING"
TREND_STABLE = "STABLE"
TREND_DEGRADING = "DEGRADING"


@dataclass
class RiskTrend:
    """How a target's risk score has moved between scans (Ders 32 items 2/8/9). A single
    scan has no trend - `previous_score`/`delta` stay None and `trend` stays STABLE
    rather than the code inventing a direction from one data point."""

    target: str
    current_score: int
    previous_score: Optional[int] = None
    delta: Optional[int] = None
    trend: str = TREND_STABLE
    history: List[int] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "current_score": self.current_score,
            "previous_score": self.previous_score,
            "delta": self.delta,
            "trend": self.trend,
            "history": list(self.history),
        }
