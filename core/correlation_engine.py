from __future__ import annotations

from typing import Any, Dict, List, Set

# Dangerous signal *combinations* and the risk-score bonus they add. Distinct from
# core/rule_engine.py's YAML rules (which are qualitative, per-finding severity rules) -
# this table only produces a quantitative bonus, one entry per correlated attack path.
CORRELATION_RULES: List[Dict[str, Any]] = [
    {
        "label": "Weak transport & cookie security posture",
        "conditions": {"missing_csp", "missing_hsts", "missing_secure_cookie"},
        "bonus": 35,
    },
    {
        "label": "Exposed CMS login without MFA",
        "conditions": {"cms_wordpress", "login_page_present", "mfa_not_detected"},
        "bonus": 20,
    },
    {
        "label": "Publicly documented, unauthenticated API",
        "conditions": {"public_swagger_exposed", "missing_authentication"},
        "bonus": 25,
    },
    {
        "label": "Directly exposed origin service with no CDN in front of it",
        "conditions": {"exposed_service", "origin_ip_exposed_without_cdn"},
        "bonus": 10,
    },
]


class CorrelationEngine:
    """Correlates findings across analyzer domains into a quantitative risk bonus
    (Ders 22 item 3/11) - e.g. Missing CSP + Missing HSTS + Missing Secure Cookie -> +35."""

    def correlate(self, conditions: Set[str]) -> List[Dict[str, Any]]:
        return [
            {"label": rule["label"], "bonus": rule["bonus"], "conditions": sorted(rule["conditions"])}
            for rule in CORRELATION_RULES
            if rule["conditions"] <= conditions
        ]

    def total_bonus(self, matches: List[Dict[str, Any]]) -> int:
        return sum(match["bonus"] for match in matches)
