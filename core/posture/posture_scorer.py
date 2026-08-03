from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.posture.posture_analyzer import load_posture_config
from models.posture_score import PostureFactor

DEFAULT_WEIGHTS = {
    "risk": 25,
    "critical": 20,
    "persistence": 15,
    "exposure": 15,
    "correlation": 10,
    "trend": 15,
}


class PostureScorer:
    """Ders 34 item 9: combines PostureAnalyzer's raw 0-1 ratios into the six weighted
    PostureFactors and the final 0-100 score - pure arithmetic, config-driven weights,
    no data collection (that's PostureAnalyzer's job)."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_posture_config()
        self.weights: Dict[str, float] = self.config.get("weights", DEFAULT_WEIGHTS)

    def score(
        self,
        weighted_severity_ratio: float,
        critical_impact_ratio: float,
        persistence_penalty_ratio: float,
        exposure_ratio: float,
        correlation_ratio: float,
        trend_percent: int,
    ) -> Tuple[int, List[PostureFactor]]:
        factors = [
            PostureFactor(
                name="risk",
                label="Risk Distribution",
                points=self._points("risk", 1 - weighted_severity_ratio),
                max_points=self.weights.get("risk", 0),
            ),
            PostureFactor(
                name="critical",
                label="Critical Findings",
                points=self._points("critical", 1 - critical_impact_ratio),
                max_points=self.weights.get("critical", 0),
            ),
            PostureFactor(
                name="persistence",
                label="Persistent Findings",
                points=self._points("persistence", 1 - persistence_penalty_ratio),
                max_points=self.weights.get("persistence", 0),
            ),
            PostureFactor(
                name="exposure",
                label="Attack Surface",
                points=self._points("exposure", 1 - exposure_ratio),
                max_points=self.weights.get("exposure", 0),
            ),
            PostureFactor(
                name="correlation",
                label="Correlation",
                points=self._points("correlation", 1 - correlation_ratio),
                max_points=self.weights.get("correlation", 0),
            ),
            PostureFactor(
                name="trend",
                label="Historical Trend",
                points=self._points("trend", trend_percent / 100),
                max_points=self.weights.get("trend", 0),
            ),
        ]
        total = min(100, round(sum(factor.points for factor in factors)))
        return total, factors

    def _points(self, factor_name: str, health_ratio: float) -> float:
        max_points = self.weights.get(factor_name, 0)
        return round(max_points * max(0.0, min(1.0, health_ratio)), 1)
