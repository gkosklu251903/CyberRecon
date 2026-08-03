from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.attack_surface.asset_manager import load_attack_surface_config
from models.attack_surface import SurfaceAsset

DEFAULT_RISK_WEIGHTS = {"exposure": 35, "criticality": 35, "finding_impact": 30}
DEFAULT_FINDING_SEVERITY_WEIGHT = {"Critical": 100, "High": 60, "Medium": 30, "Low": 10, "Info": 2}
DEFAULT_RISK_BANDS = [
    {"min": 75, "level": "HIGH"},
    {"min": 45, "level": "MEDIUM"},
    {"min": 0, "level": "LOW"},
]


class SurfaceScorer:
    """Ders 38 item 7: Attack Surface Risk = Exposure + Criticality + Finding Impact,
    weighted so the three add up to a 0-100 score (the same "percentage of max points"
    convention core/posture/posture_scorer.py and core/correlation/correlation_scorer.py
    already use), then item 11's Priority Ranking on top of that."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_attack_surface_config()
        self.weights: Dict[str, int] = self.config.get("risk_weights", DEFAULT_RISK_WEIGHTS)
        self.severity_weight: Dict[str, int] = self.config.get(
            "finding_severity_weight", DEFAULT_FINDING_SEVERITY_WEIGHT
        )
        self.bonus_per_extra: int = self.config.get("finding_impact_bonus_per_extra", 5)
        self.bonus_cap: int = self.config.get("finding_impact_bonus_cap", 30)
        self.risk_bands: List[Dict[str, Any]] = self.config.get("risk_bands", DEFAULT_RISK_BANDS)

    def finding_impact(self, asset: SurfaceAsset) -> int:
        if not asset.finding_severity_counts:
            return 0
        worst = max(self.severity_weight.get(severity, 0) for severity in asset.finding_severity_counts)
        extra = max(0, asset.finding_count - 1)
        bonus = min(self.bonus_cap, extra * self.bonus_per_extra)
        return min(100, worst + bonus)

    def score(self, asset: SurfaceAsset) -> None:
        impact = self.finding_impact(asset)
        total = (
            self.weights.get("exposure", 0) * (asset.exposure / 100)
            + self.weights.get("criticality", 0) * (asset.criticality / 100)
            + self.weights.get("finding_impact", 0) * (impact / 100)
        )
        asset.risk_score = min(100, round(total))
        asset.risk_level = self._risk_level(asset.risk_score)

    def score_all(self, assets: List[SurfaceAsset]) -> None:
        for asset in assets:
            self.score(asset)

    def _risk_level(self, risk_score: int) -> str:
        for band in self.risk_bands:
            if risk_score >= band["min"]:
                return band["level"]
        return self.risk_bands[-1]["level"]

    def rank(self, assets: List[SurfaceAsset], limit: int = 5) -> List[Dict[str, Any]]:
        """Item 11's Priority Ranking - highest attack-surface-risk assets first, each
        annotated with *why* (item 11's "Exposure: High / Criticality: High / Findings: 4
        / Persistent: 2" breakdown) so a report doesn't just show a bare score."""
        ranked = sorted(assets, key=lambda asset: asset.risk_score, reverse=True)
        return [
            {
                "id": asset.id,
                "value": asset.value,
                "type": asset.type,
                "risk_score": asset.risk_score,
                "risk_level": asset.risk_level,
                "exposure": asset.exposure,
                "criticality": asset.criticality,
                "findings": asset.finding_count,
            }
            for asset in ranked[:limit]
            if asset.risk_score > 0
        ]
