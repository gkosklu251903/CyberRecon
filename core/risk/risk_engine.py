from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from core.risk.correlation_engine import FindingCorrelationEngine
from core.risk.risk_factors import classify_exposure, load_risk_config
from core.risk.risk_scorer import RiskScorer


class AdvancedRiskEngine:
    """Ders 31's end-to-end flow: Findings -> Correlation -> Risk Factors -> Risk Score
    -> Priority. Deliberately a distinct name from risk.risk_engine.RiskEngine (the
    pre-existing total-score aggregator decision_engine.engine.DecisionEngine already
    depends on) - that one sums per-module scores into a single total; this one produces
    a full 0-100 breakdown *per finding*, which is a different enough job to be worth
    keeping as two classes rather than merging or renaming the old one out from under
    its existing callers."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        correlation_engine: Optional[FindingCorrelationEngine] = None,
        scorer: Optional[RiskScorer] = None,
    ) -> None:
        self.config = config if config is not None else load_risk_config()
        self.correlation_engine = correlation_engine or FindingCorrelationEngine(self.config)
        self.scorer = scorer or RiskScorer(self.config)

    def evaluate(
        self,
        findings: List[Dict[str, Any]],
        conditions: Set[str],
        network_report: Dict[str, Any],
        threat_intel_report: Dict[str, Any],
    ) -> Dict[str, Any]:
        exposure = classify_exposure(network_report, threat_intel_report)
        correlations = self.correlation_engine.correlate(conditions, findings)
        priority_points = self.config.get("correlation_priority_points", {})
        correlation_max = self.config.get("weights", {}).get("correlation", 20)

        scored_findings: List[Dict[str, Any]] = []
        for finding in findings:
            points, reasons = self.correlation_engine.correlation_points_for_finding(
                finding, correlations, conditions, priority_points, correlation_max
            )
            risk_score = self.scorer.score(finding, exposure, points, reasons)
            scored_findings.append({**finding, "risk": risk_score.to_dict()})

        priority_queue = sorted(scored_findings, key=lambda entry: entry["risk"]["score"], reverse=True)

        return {
            "exposure": exposure,
            "findings": scored_findings,
            "priority_queue": [
                {
                    "title": entry.get("title"),
                    "category": entry.get("category"),
                    "score": entry["risk"]["score"],
                    "priority": entry["risk"]["priority"],
                }
                for entry in priority_queue
            ],
            "correlations": [correlation.to_dict() for correlation in correlations],
        }
