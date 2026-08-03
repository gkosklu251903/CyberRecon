from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.posture.posture_analyzer import PostureAnalyzer, load_posture_config
from core.posture.posture_grader import PostureGrader
from core.posture.posture_scorer import PostureScorer
from core.risk.risk_factors import classify_exposure
from models.correlation_result import CorrelationResult
from models.finding_lifecycle import FindingLifecycle
from models.security_posture import SecurityPosture


class SecurityPostureEngine:
    """Ders 34's top-level orchestrator: Scan Results -> Risk Engine (Ders 31) +
    Correlation (Ders 33) + Historical (Ders 32) -> Security Posture -> Score/Grade/Trend
    -> Recommendations. Wires PostureAnalyzer (feature extraction), PostureScorer
    (weighted combination) and PostureGrader (score -> grade/risk/priority) together;
    nothing else in the codebase needs to know those three exist separately."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        analyzer: Optional[PostureAnalyzer] = None,
        scorer: Optional[PostureScorer] = None,
        grader: Optional[PostureGrader] = None,
    ) -> None:
        self.config = config if config is not None else load_posture_config()
        self.analyzer = analyzer or PostureAnalyzer(self.config)
        self.scorer = scorer or PostureScorer(self.config)
        self.grader = grader or PostureGrader(self.config)
        self.top_recommendations = self.config.get("top_recommendations", 5)

    def evaluate(
        self,
        target: str,
        findings: List[Dict[str, Any]],
        network_report: Optional[Dict[str, Any]] = None,
        threat_intel_report: Optional[Dict[str, Any]] = None,
        port_report: Optional[Dict[str, Any]] = None,
        api_report: Optional[Dict[str, Any]] = None,
        lifecycles: Optional[List[FindingLifecycle]] = None,
        correlation_results: Optional[List[CorrelationResult]] = None,
        risk_trend: Optional[str] = None,
        recommendations: Optional[List[Dict[str, Any]]] = None,
        attack_surface: Optional[Dict[str, Any]] = None,
        vulnerabilities: Optional[Dict[str, Any]] = None,
        secrets: Optional[Dict[str, Any]] = None,
    ) -> SecurityPosture:
        lifecycle_by_title = {lifecycle.title: lifecycle for lifecycle in (lifecycles or [])}

        severity_counts = self.analyzer.severity_counts(findings)
        weighted_severity_ratio = self.analyzer.weighted_severity_ratio(findings)
        critical_impact_ratio = self.analyzer.critical_impact_ratio(findings)
        persistence_penalty_ratio, lifecycle_counts = self.analyzer.persistence_stats(
            findings, lifecycle_by_title
        )

        exposure = classify_exposure(network_report or {}, threat_intel_report or {})
        attack_surface_size = self._attack_surface_size(port_report or {}, api_report or {})
        exposure_ratio = self.analyzer.exposure_ratio(exposure, attack_surface_size)

        correlation_ratio = self.analyzer.correlation_ratio(correlation_results or [])
        trend_percent = self.analyzer.trend_percent_for(risk_trend)

        score, breakdown = self.scorer.score(
            weighted_severity_ratio,
            critical_impact_ratio,
            persistence_penalty_ratio,
            exposure_ratio,
            correlation_ratio,
            trend_percent,
        )

        categories = self.analyzer.category_health(findings)
        categories["Risk"] = round(100 * (1 - weighted_severity_ratio))
        categories["Persistence"] = round(100 * (1 - persistence_penalty_ratio))
        categories["Historical Trend"] = trend_percent

        priority_recommendations = [
            recommendation.get("title")
            for recommendation in (recommendations or [])[: self.top_recommendations]
            if recommendation.get("title")
        ]

        return SecurityPosture(
            target=target,
            score=score,
            grade=self.grader.grade_for(score),
            risk=self.grader.risk_for(score),
            trend=risk_trend or "STABLE",
            decision_priority=self.grader.decision_priority_for(score),
            breakdown=breakdown,
            categories=categories,
            severity_counts=severity_counts,
            lifecycle_counts=lifecycle_counts,
            priority_recommendations=priority_recommendations,
            attack_surface=attack_surface or {},
            vulnerabilities=vulnerabilities or {},
            secrets=secrets or {},
        )

    def _attack_surface_size(self, port_report: Dict[str, Any], api_report: Dict[str, Any]) -> int:
        open_ports = sum(1 for port in port_report.get("ports", []) if port.get("status") == "OPEN")
        endpoints = len(api_report.get("discovery", {}).get("endpoints", []))
        return open_ports + endpoints
