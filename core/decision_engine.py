from __future__ import annotations

from typing import Any, Dict, List, Set

from core.confidence_engine import ConfidenceEngine
from core.correlation_engine import CorrelationEngine
from core.mitre_engine import MitreEngine
from core.owasp_engine import OwaspEngine
from core.recommendation_engine import RecommendationEngine
from core.risk.risk_engine import AdvancedRiskEngine
from core.rule_engine import Rule, RuleEngine
from core.scoring_engine import ScoringEngine
from models.scan_context import ScanContext

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
TOP_FINDINGS_LIMIT = 10

# Maps rule-id prefixes to the same category strings decision_engine/engine.py already
# uses for base findings (see its _collect_findings/_findings_from_raw default_category
# args), so rule-engine matches land in the same finding_groups bucket instead of a
# near-duplicate one (e.g. "Header" vs "Headers").
RULE_ID_PREFIX_CATEGORY = {
    "WEB": "Header",
    "CMS": "CMS",
    "API": "API",
    "AUTH": "AuthSession",
    "NET": "Network",
}

HEADER_NAME_TO_CONDITION = {
    "Content-Security-Policy": "missing_csp",
    "Strict-Transport-Security": "missing_hsts",
    "X-Frame-Options": "missing_x_frame_options",
    "X-Content-Type-Options": "missing_x_content_type_options",
    "Referrer-Policy": "missing_referrer_policy",
}

# Reports that already emit finding "type" tags in <report>["decision_payload"]["findings"]
# (see decision_engine/mappings.py's WEBFINDING_TO_OWASP/MITRE keys for the vocabulary).
TYPE_TAGGED_REPORTS = (
    "web_analysis",
    "secret_discovery",
    "api_discovery",
    "tech_fingerprint",
    "auth_session",
)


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
        self.correlation_engine = CorrelationEngine()
        self.scoring_engine = ScoringEngine()
        self.mitre_engine = MitreEngine()
        self.owasp_engine = OwaspEngine()
        self.advanced_risk_engine = AdvancedRiskEngine()

    def evaluate(self, context: ScanContext) -> Dict[str, Any]:
        reports = context.reports
        decision_report = reports.get("scoring", {})

        conditions = self._extract_conditions(context)
        rule_matches = self.rule_engine.evaluate(conditions)
        correlation_matches = self.correlation_engine.correlate(conditions)
        correlation_bonus = self.correlation_engine.total_bonus(correlation_matches)
        mitre_mappings = self.mitre_engine.map_conditions(conditions)
        mitre_tactic_summary = self.mitre_engine.tactic_summary(mitre_mappings)
        owasp_mappings = self.owasp_engine.map_conditions(conditions)
        owasp_category_summary = self.owasp_engine.category_summary(owasp_mappings)
        owasp_coverage = self.owasp_engine.coverage(owasp_mappings)
        intelligence = self._correlate_intelligence(mitre_mappings, owasp_mappings)
        passive_recon_summary = reports.get("passive_recon", {}).get("summary", {})

        merged_findings = self._merge_findings(decision_report.get("findings", []), rule_matches)

        # Ders 31: score every finding (severity/confidence/exposure/asset criticality/
        # correlation), then let *that* score - not raw severity alone - decide which
        # findings are "priority" here, in finding_groups, in the Knowledge Graph's
        # finding nodes, and everywhere downstream that reads priority_findings.
        advanced_risk = self.advanced_risk_engine.evaluate(
            merged_findings, conditions, reports.get("network", {}), reports.get("threat_intel", {})
        )
        scored_findings = advanced_risk["findings"]
        priority_findings = sorted(
            scored_findings, key=lambda finding: finding["risk"]["score"], reverse=True
        )[:TOP_FINDINGS_LIMIT]
        finding_groups = self._group_by_category(scored_findings)

        confidence = self._build_confidence(context)
        recommendations = self.recommendation_engine.build(conditions, mitre_mappings, owasp_mappings)
        recommendation_groups = self.recommendation_engine.group_by_category(recommendations)

        overall_score = min(100, decision_report.get("total_risk_score", 0) + correlation_bonus)
        overall_risk = decision_report.get("risk_level", "Unknown")
        attack_surface_score = self.scoring_engine.attack_surface_score(reports)
        exposure_score = self.scoring_engine.exposure_score(reports, conditions)
        security_score = self.scoring_engine.security_score(
            overall_score, attack_surface_score, exposure_score
        )

        return {
            "overall_score": overall_score,
            "overall_risk": overall_risk,
            "security_score": security_score,
            "attack_surface_score": attack_surface_score,
            "exposure_score": exposure_score,
            "correlation_matches": correlation_matches,
            "priority_findings": priority_findings,
            "finding_groups": finding_groups,
            "recommendations": [recommendation.to_dict() for recommendation in recommendations],
            "recommendation_groups": recommendation_groups,
            "confidence": confidence,
            "mitre_mappings": [mapping.to_dict() for mapping in mitre_mappings],
            "mitre_tactic_summary": mitre_tactic_summary,
            "owasp_mappings": [mapping.to_dict() for mapping in owasp_mappings],
            "owasp_category_summary": owasp_category_summary,
            "owasp_coverage": owasp_coverage,
            "intelligence": intelligence,
            "passive_recon_summary": passive_recon_summary,
            "advanced_risk": advanced_risk,
            "summary": {
                "overall_risk": overall_risk,
                "attack_surface_score": attack_surface_score,
                "security_score": security_score,
                "exposure_score": exposure_score,
                "recommendations_count": len(recommendations),
            },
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

        ssl_info = reports.get("network", {}).get("ssl_info", {}) or {}
        if ssl_info.get("expired"):
            conditions.add("ssl_expired")
        elif ssl_info.get("days_left") is not None and ssl_info["days_left"] < 30:
            conditions.add("ssl_expiring_soon")

        if any(port.get("status") == "OPEN" for port in reports.get("ports", {}).get("ports", [])):
            conditions.add("exposed_service")

        # Threat intelligence (Ders 27 item 16): a hosting/CDN fact alone is never a
        # finding, but "no CDN in front of the origin IP" turns any exposed service into
        # a directly-reachable attack surface instead of one filtered by an edge network.
        network_report = reports.get("network", {})
        cdn_info = reports.get("threat_intel", {}).get("cdn", {}) or {}
        if network_report.get("ip_addresses") and not cdn_info.get("detected"):
            conditions.add("origin_ip_exposed_without_cdn")

        return conditions

    def _merge_findings(
        self, base_findings: List[Dict[str, Any]], rule_matches: List[Rule]
    ) -> List[Dict[str, Any]]:
        merged = list(base_findings)
        for rule in rule_matches:
            merged.append(
                {
                    "title": rule.id,
                    "description": rule.recommendation,
                    "severity": rule.severity,
                    "category": RULE_ID_PREFIX_CATEGORY.get(rule.id.split("-")[0], "RuleEngine"),
                    "recommendation": rule.recommendation,
                    "owasp_top10": rule.owasp,
                    "mitre_techniques": rule.mitre,
                    "confidence": 85,
                }
            )
        merged.sort(key=lambda finding: SEVERITY_RANK.get(finding.get("severity"), len(SEVERITY_RANK)))
        return merged

    def _group_by_category(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        groups: Dict[str, int] = {}
        for finding in findings:
            category = finding.get("category") or "Other"
            groups[category] = groups.get(category, 0) + 1
        return groups

    def _correlate_intelligence(
        self, mitre_mappings: List[Any], owasp_mappings: List[Any]
    ) -> List[Dict[str, Any]]:
        """Joins MITRE and OWASP mappings by finding_type (Ders 24 item 10) - the same
        finding classified from two different security perspectives at once."""
        mitre_by_type = {mapping.finding_type: mapping.to_dict() for mapping in mitre_mappings}
        owasp_by_type = {mapping.finding_type: mapping.to_dict() for mapping in owasp_mappings}
        finding_types = sorted(set(mitre_by_type) | set(owasp_by_type))
        return [
            {
                "finding_type": finding_type,
                "owasp": owasp_by_type.get(finding_type),
                "mitre": mitre_by_type.get(finding_type),
            }
            for finding_type in finding_types
        ]

    def _build_confidence(self, context: ScanContext) -> Dict[str, Any]:
        confidence: Dict[str, Any] = {}
        tech_fingerprint_report = context.reports.get("tech_fingerprint", {})

        cms = tech_fingerprint_report.get("cms", {}) or {}
        detected_name = cms.get("detected")
        if detected_name:
            candidate = next((c for c in cms.get("candidates", []) if c.get("name") == detected_name), None)
            evidence_count = len(candidate.get("evidence", [])) if candidate else 0
            score = self.confidence_engine.score_technology(
                evidence_count, confirmed=bool(cms.get("version"))
            )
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
