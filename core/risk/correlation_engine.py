from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from core.logger import warning
from core.risk.risk_factors import load_risk_config
from models.correlation import Correlation

# condition -> the finding category it's expected to show up on, so a matched
# correlation rule (or a single-condition exploitability hit) can be tied back to real
# findings from this scan instead of just restating the rule that fired. Same vocabulary
# core/decision_engine.py._extract_conditions produces for rules/*.yaml.
CONDITION_CATEGORY_MAP = {
    "missing_csp": "Header",
    "missing_hsts": "Header",
    "missing_x_frame_options": "Header",
    "missing_x_content_type_options": "Header",
    "missing_referrer_policy": "Header",
    "missing_secure_cookie": "AuthSession",
    "missing_httponly_cookie": "AuthSession",
    "session_cookie_missing_httponly": "AuthSession",
    "login_page_present": "AuthSession",
    "mfa_not_detected": "AuthSession",
    "jwt_alg_none": "AuthSession",
    "missing_authentication": "API",
    "public_swagger_exposed": "API",
    "graphql_introspection_enabled": "API",
    "git_exposure": "SecretDiscovery",
    "possible_secret": "SecretDiscovery",
    "directory_listing": "SecretDiscovery",
    "cms_wordpress": "CMS",
    "cms_eol_version": "CMS",
    "cms_outdated_version": "CMS",
    "exposed_service": "Service",
    "ssl_expired": "Network",
    "ssl_expiring_soon": "Network",
    "origin_ip_exposed_without_cdn": "Network",
    "cors_wildcard_credentials": "WebAnalysis",
}


@dataclass
class CorrelationRule:
    id: str
    label: str
    conditions: List[str]
    priority: str


class FindingCorrelationEngine:
    """Finds combinations of independently-unremarkable findings that, together,
    indicate materially higher risk (Ders 31 item 3) - e.g. a public API plus an
    authentication weakness is worse than either finding alone. Rules live in
    config/risk.yaml (item 8), not in code, so adding a new correlation is a YAML edit."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_risk_config()
        self.rules = self._load_rules(self.config.get("correlation_rules", []))
        self.exploitability_conditions = set(self.config.get("exploitability_conditions", []))
        self.exploitability_bonus = self.config.get("exploitability_bonus", 0)

    def _load_rules(self, raw_rules: List[Dict[str, Any]]) -> List[CorrelationRule]:
        rules: List[CorrelationRule] = []
        for raw in raw_rules:
            rule_id = str(raw.get("id", "")).strip()
            conditions = [str(c) for c in (raw.get("conditions") or [])]
            if not rule_id or not conditions:
                warning(f"FindingCorrelationEngine: skipping malformed correlation rule {raw!r}")
                continue
            rules.append(
                CorrelationRule(
                    id=rule_id,
                    label=str(raw.get("label", rule_id)),
                    conditions=conditions,
                    priority=str(raw.get("priority", "medium")).lower(),
                )
            )
        return rules

    def correlate(self, conditions: Set[str], findings: List[Dict[str, Any]]) -> List[Correlation]:
        matches: List[Correlation] = []
        for rule in self.rules:
            if not set(rule.conditions) <= conditions:
                continue
            related_categories = {
                CONDITION_CATEGORY_MAP[condition]
                for condition in rule.conditions
                if condition in CONDITION_CATEGORY_MAP
            }
            finding_titles = [
                finding["title"]
                for finding in findings
                if finding.get("category") in related_categories and finding.get("title")
            ]
            matches.append(
                Correlation(
                    id=rule.id,
                    label=rule.label,
                    priority=rule.priority,
                    conditions=list(rule.conditions),
                    finding_titles=finding_titles,
                )
            )
        return matches

    def correlation_points_for_finding(
        self,
        finding: Dict[str, Any],
        correlations: List[Correlation],
        conditions: Set[str],
        priority_points: Dict[str, int],
        max_points: int,
    ) -> Tuple[int, List[str]]:
        """The max priority-points across every correlation chain this finding
        participates in, plus a small bonus when the finding's own category matches a
        single-condition exploitability indicator that's actually present in this scan
        (Ders 31 item 2's "Exploitability Indicators" factor)."""
        points = 0
        reasons: List[str] = []
        title = finding.get("title")

        for correlation in correlations:
            if title in correlation.finding_titles:
                reasons.append(correlation.label)
                points = max(points, priority_points.get(correlation.priority, 0))

        category = finding.get("category")
        for condition in self.exploitability_conditions:
            if condition in conditions and CONDITION_CATEGORY_MAP.get(condition) == category:
                points = min(max_points, points + self.exploitability_bonus)
                reasons.append("a known exploitability indicator")
                break

        return min(points, max_points), reasons
