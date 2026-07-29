from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class RecommendationRule:
    id: str
    finding_type: str
    category: str
    priority: str
    title: str
    description: str
    remediation: str
    impact: str
    effort: str


class RecommendationDeduplicator:
    """Groups matched rules sharing the same `id` into one recommendation entry (Ders 25
    item 6) - e.g. login_page_present + mfa_not_detected + session_cookie_missing_httponly
    all resolve to REC-AUTH-001, collapsing to one "Review authentication configuration"
    recommendation with `finding_ids`/`evidence` from all three instead of three
    near-identical entries."""

    def deduplicate(self, matched_rules: List[RecommendationRule]) -> List[Dict[str, Any]]:
        groups: "dict[str, Dict[str, Any]]" = {}

        for rule in matched_rules:
            group = groups.get(rule.id)
            if group is None:
                group = {
                    "id": rule.id,
                    "category": rule.category,
                    "title": rule.title,
                    "remediation": rule.remediation,
                    "priority": rule.priority,
                    "impact": rule.impact,
                    "effort": rule.effort,
                    "finding_ids": [],
                    "evidence": [],
                }
                groups[rule.id] = group

            if rule.finding_type not in group["finding_ids"]:
                group["finding_ids"].append(rule.finding_type)
            if rule.description and rule.description not in group["evidence"]:
                group["evidence"].append(rule.description)

        return list(groups.values())
