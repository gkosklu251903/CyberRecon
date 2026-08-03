"""Ders 43 item 7 - the Decision Score formula.

    Decision Score = Risk * 0.40 + Exposure * 0.20 + Confidence * 0.20 + Criticality * 0.20

All four inputs are already 0-100 numbers by the time they reach this class (risk/
exposure/confidence/criticality are computed per asset-group by
core/decision/decision_engine.py from the underlying engines' own risk_score/exposure/
criticality/confidence fields) - ScoringEngine's only job is the weighted sum and its
per-dimension breakdown, kept as two separate methods so
core/decision/explanation_engine.py can show *how* a score was built (item 32), not just
the final number.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

DEFAULT_WEIGHTS = {"risk": 0.40, "exposure": 0.20, "confidence": 0.20, "criticality": 0.20}


class ScoringEngine(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        weights = self.config.get("scoring", {}).get("weights", DEFAULT_WEIGHTS)
        self.weights = {**DEFAULT_WEIGHTS, **weights}

    def breakdown(
        self, risk: float, exposure: float, confidence: float, criticality: float
    ) -> Dict[str, float]:
        return {
            "risk": risk * self.weights["risk"],
            "exposure": exposure * self.weights["exposure"],
            "confidence": confidence * self.weights["confidence"],
            "criticality": criticality * self.weights["criticality"],
        }

    def score(self, risk: float, exposure: float, confidence: float, criticality: float) -> int:
        parts = self.breakdown(risk, exposure, confidence, criticality)
        total = sum(parts.values())
        return max(0, min(100, round(total)))
