from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class ScanSnapshot:
    """A permanent record of one scan's outcome (Ders 32 item 1/11) - just enough to
    compare against later scans of the same target without re-reading the full scan
    result. `risk_score`/`risk_priority` come straight from
    RuleBasedDecisionEngine.evaluate()'s already-bounded overall_score/overall_risk
    (Ders 22/25), not a new scoring pass."""

    scan_id: str
    target: str
    timestamp: str
    risk_score: int
    risk_priority: str
    severity_counts: Dict[str, int]
    findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations_count: int = 0
    assets: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "timestamp": self.timestamp,
            "risk_score": self.risk_score,
            "risk_priority": self.risk_priority,
            "severity_counts": self.severity_counts,
            "findings": self.findings,
            "recommendations_count": self.recommendations_count,
            "assets": self.assets,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ScanSnapshot":
        return cls(
            scan_id=data["scan_id"],
            target=data["target"],
            timestamp=data["timestamp"],
            risk_score=data.get("risk_score", 0),
            risk_priority=data.get("risk_priority", "Unknown"),
            severity_counts=data.get("severity_counts", {}),
            findings=data.get("findings", []),
            recommendations_count=data.get("recommendations_count", 0),
            assets=data.get("assets", {}),
        )
