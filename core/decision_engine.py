from __future__ import annotations

from typing import Any, Dict, List, Set

from core.confidence_engine import ConfidenceEngine
from core.recommendation_engine import RecommendationEngine
from core.rule_engine import Rule, RuleEngine
from models.scan_context import ScanContext

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
TOP_FINDINGS_LIMIT = 10
RULE_MATCH_SCORE_BONUS = 5

HEADER_NAME_TO_CONDITION = {
    "Content-Security-Policy": "missing_csp",
    "Strict-Transport-Security": "missing_hsts",
    "X-Frame-Options": "missing_x_frame_options",
    "X-Content-Type-Options": "missing_x_content_type_options",
    "Referrer-Policy": "missing_referrer_policy",
}

# Reports that already emit finding "type" tags in <report>["decision_payload"]["findings"]
# (see decision_engine/mappings.py's WEBFINDING_TO_OWASP/MITRE keys for the vocabulary).
TYPE_TAGGED_REPORTS = ("web_analysis", "secret_discovery", "api_discovery", "tech_fingerprint", "auth_session")


class RuleBasedDecisionEngine:
    """Correlates every analyzer's output into a ranked view: compound rule matches
    (core/rule_engine.py), a confidence score per detection with false-positive dampening
    (core/confidence_engine.py), and a prioritized recommendation list
    (core/recommendation_engine.py). Sits *after* decision_engine.engine.DecisionEngine in
    the pipeline and adds a second, ranked report - it does not replace decision_report."""

    def __init__(self) -> None:
        self.rule_engine = RuleEngine()
        self.confidence_engine = ConfidenceEngine()
        self.recommendation_engine = RecommendationEngine()

    def evaluate(self, context: ScanContext) -> Dict[str, Any]:
        reports = context.reports
        decision_report = reports.get("scoring", {})

        conditions = self._extract_conditions(context)
        rule_matches = self.rule_engine.evaluate(conditions)

        priority_findings = self._priority_findings(decision_report.get("findings", []), rule_matches)
        confidence = self._build_confidence(context)
        recommendations = self.recommendation_engine.build(
            decision_report.get("recommendations", []), rule_matches
        )
        overall_score = min(
            100, decision_report.get("total_risk_score", 0) + RULE_MATCH_SCORE_BONUS * len(rule_matches)
        )

        return {
            "overall_score": overall_score,
            "priority_findings": priority_findings,
            "recommendations": recommendations,
            "confidence": confidence,
        }

    def _extract_conditions(self, context: ScanContext) -> Set[str]:
        reports = context.reports
        conditions: Set[str] = set()

        headers_report = reports.get("headers", {})
        for missing_name in headers_report.get("missing", []):
            condition = HEADER_NAME_TO_CONDITION.get(missing_name)
            if condition:
                conditions.add(condition)

        for report_key in TYPE_TAGGED_REPORTS:
            report = reports.get(report_key, {})
            for finding in report.get("decision_payload", {}).get("findings", []):
                finding_type = finding.get("type")
                if finding_type:
                    conditions.add(finding_type)

        cms = reports.get("tech_fingerprint", {}).get("cms", {}) or {}
        if cms.get("detected") == "WordPress":
            conditions.add("cms_wordpress")

        auth_session_report = reports.get("auth_session", {})
        if auth_session_report.get("discovery", {}).get("login_found"):
            conditions.add("login_page_present")
            if not auth_session_report.get("mfa", {}).get("mfa_detected"):
                conditions.add("mfa_not_detected")

        return conditions

    def _priority_findings(
        self, base_findings: List[Dict[str, Any]], rule_matches: List[Rule]
    ) -> List[Dict[str, Any]]:
        merged = list(base_findings)
        for rule in rule_matches:
            merged.append(
                {
                    "title": rule.id,
                    "description": rule.recommendation,
                    "severity": rule.severity,
                    "category": "RuleEngine",
                    "recommendation": rule.recommendation,
                    "owasp_top10": rule.owasp,
                    "mitre_techniques": rule.mitre,
                    "confidence": 85,
                }
            )
        merged.sort(key=lambda finding: SEVERITY_RANK.get(finding.get("severity"), len(SEVERITY_RANK)))
        return merged[:TOP_FINDINGS_LIMIT]

    def _build_confidence(self, context: ScanContext) -> Dict[str, Any]:
        confidence: Dict[str, Any] = {}
        tech_fingerprint_report = context.reports.get("tech_fingerprint", {})

        cms = tech_fingerprint_report.get("cms", {}) or {}
        detected_name = cms.get("detected")
        if detected_name:
            candidate = next(
                (c for c in cms.get("candidates", []) if c.get("name") == detected_name), None
            )
            evidence_count = len(candidate.get("evidence", [])) if candidate else 0
            score = self.confidence_engine.score_technology(evidence_count, confirmed=bool(cms.get("version")))
            confidence["cms"] = {
                "name": detected_name,
                "score": score,
                "label": self.confidence_engine.label_for_score(score),
            }

        detected_server = (tech_fingerprint_report.get("server", {}) or {}).get("server")
        if detected_server:
            raw_server = context.raw_headers.get("Server") or context.raw_headers.get("server")
            conflict = self.confidence_engine.detect_conflict(raw_server, detected_server)
            score = self.confidence_engine.apply_false_positive_reduction(90, conflict)
            confidence["server"] = {
                "name": detected_server,
                "score": score,
                "label": self.confidence_engine.label_for_score(score),
                "conflict_with_raw_header": conflict,
            }

        return confidence
