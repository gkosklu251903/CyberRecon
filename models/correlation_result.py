from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from models.asset_relationship import AssetRelationship


@dataclass
class CorrelationResult:
    """Ders 33 item 13's per-asset JSON shape: every finding grouped under one asset,
    every relationship detected between them, and the combined correlation/priority
    verdict that Risk Engine integration (item 10) produces from it. One instance per
    asset in a scan, built by core/correlation/correlation_engine.AssetFindingCorrelationEngine."""

    asset: str
    findings: List[Dict[str, Any]] = field(default_factory=list)
    correlations: List[AssetRelationship] = field(default_factory=list)
    correlation_score: int = 0
    priority: str = "INFO"
    historical_summary: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asset": self.asset,
            "findings": [
                {
                    "title": finding.get("title"),
                    "category": finding.get("category"),
                    "severity": finding.get("severity"),
                    "risk_score": (finding.get("risk") or {}).get("score"),
                }
                for finding in self.findings
            ],
            "correlations": [correlation.to_dict() for correlation in self.correlations],
            "correlation_score": self.correlation_score,
            "priority": self.priority,
            "historical": dict(self.historical_summary),
        }
