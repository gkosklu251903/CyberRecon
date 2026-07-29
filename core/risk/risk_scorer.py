from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.risk.risk_explainer import RiskExplainer
from core.risk.risk_factors import RiskFactorCalculator, load_risk_config
from models.risk import PRIORITY_CRITICAL, RiskScore
from models.risk_factor import RiskFactor

DEFAULT_SCORE_BANDS = [
    {"max": 19, "priority": "INFO"},
    {"max": 39, "priority": "LOW"},
    {"max": 59, "priority": "MEDIUM"},
    {"max": 79, "priority": "HIGH"},
    {"max": 100, "priority": PRIORITY_CRITICAL},
]


class RiskScorer:
    """Combines every RiskFactor into one 0-100 RiskScore + priority band (Ders 31 items
    1/10) - pure aggregation, the arithmetic itself lives in RiskFactorCalculator and the
    wording in RiskExplainer."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        factor_calculator: Optional[RiskFactorCalculator] = None,
        explainer: Optional[RiskExplainer] = None,
    ) -> None:
        self.config = config if config is not None else load_risk_config()
        self.factors = factor_calculator or RiskFactorCalculator(self.config)
        self.explainer = explainer or RiskExplainer()
        self.score_bands = self.config.get("score_bands") or DEFAULT_SCORE_BANDS

    def score(
        self,
        finding: Dict[str, Any],
        exposure: str,
        correlation_points: int,
        correlation_reasons: List[str],
    ) -> RiskScore:
        factors: List[RiskFactor] = [
            self.factors.severity_factor(finding),
            self.factors.confidence_factor(finding),
            self.factors.exposure_factor(exposure),
            self.factors.asset_criticality_factor(finding),
            self.factors.correlation_factor(correlation_points, correlation_reasons),
        ]
        total = min(100, round(sum(factor.points for factor in factors)))
        priority = self._priority_for(total)
        explanation = self.explainer.explain(factors)
        return RiskScore(score=total, priority=priority, factors=factors, explanation=explanation)

    def _priority_for(self, score: int) -> str:
        for band in self.score_bands:
            if score <= band["max"]:
                return band["priority"]
        return self.score_bands[-1]["priority"]
