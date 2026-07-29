from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.correlation.correlation_rules import (
    DEFAULT_PRIORITY_BANDS,
    CorrelationRule,
    load_correlation_config,
)
from models.asset_relationship import AssetRelationship

DEFAULT_COMBINE_WEIGHTS = {"finding_risk": 40, "correlation": 25, "historical": 15, "asset_criticality": 20}
DEFAULT_HISTORICAL_PERCENT = {"NEW": 0, "ACTIVE": 50, "PERSISTENT": 100, "RESOLVED": 0}


class CorrelationScorer:
    """Ders 33 items 9/10: turns the AssetRelationships detected for one asset into a
    correlation strength score (item 9 - "Bu skor doğrudan zafiyet skoru değildir",
    deliberately kept separate from risk), then combines that with the asset's finding
    risk, historical persistence, and asset criticality into one final priority (item 10)."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_correlation_config()
        self.score_points: Dict[str, int] = self.config.get("score_points", {})
        self.combine_weights: Dict[str, int] = self.config.get("combine_weights", DEFAULT_COMBINE_WEIGHTS)
        self.historical_percent: Dict[str, int] = self.config.get(
            "historical_status_percent", DEFAULT_HISTORICAL_PERCENT
        )
        self.priority_bands: List[Dict[str, Any]] = self.config.get("priority_bands", DEFAULT_PRIORITY_BANDS)

    def correlation_score(self, correlations: List[AssetRelationship]) -> int:
        """Additive strength-of-relationship score (item 9's worked example: Same Asset
        +30, Same Technology +15, ... = 85). Each type only contributes once per asset,
        no matter how many finding pairs it matched across."""
        types_present = {correlation.type for correlation in correlations}
        total = sum(self.score_points.get(correlation_type, 0) for correlation_type in types_present)
        return min(100, total)

    def historical_percent_for_status(self, status: Optional[str]) -> int:
        return self.historical_percent.get(status or "NEW", 0)

    def combine(
        self,
        finding_risk_score: int,
        correlation_score: int,
        historical_percent: int,
        asset_criticality_ratio: float,
    ) -> int:
        """Weighted 0-100 combination (item 10's "Finding Risk + Correlation Score +
        Asset Criticality + Historical Context -> Risk Engine"), same
        percentage-of-max-points convention core/risk/risk_scorer.py already uses."""
        finding_risk_points = self.combine_weights.get("finding_risk", 0) * (finding_risk_score / 100)
        correlation_points = self.combine_weights.get("correlation", 0) * (correlation_score / 100)
        historical_points = self.combine_weights.get("historical", 0) * (historical_percent / 100)
        asset_criticality_points = self.combine_weights.get("asset_criticality", 0) * min(
            1.0, asset_criticality_ratio
        )
        total = finding_risk_points + correlation_points + historical_points + asset_criticality_points
        return min(100, round(total))

    def priority_for(self, score: int) -> str:
        for band in self.priority_bands:
            if score <= band["max"]:
                return band["priority"]
        return self.priority_bands[-1]["priority"]
