from __future__ import annotations

from typing import Any, Dict, List

from core.rule_engine import Rule

PRIORITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
IMPACT_BY_PRIORITY = {"Critical": "High", "High": "High", "Medium": "Medium", "Low": "Low"}


class RecommendationEngine:
    """Merges plain recommendation strings (from decision_report) with rule-engine
    matches into a single de-duplicated, priority-ranked list (Ders 22 item 9)."""

    def build(self, base_recommendations: List[str], rule_matches: List[Rule]) -> List[Dict[str, Any]]:
        entries: Dict[str, Dict[str, Any]] = {}

        for text in base_recommendations:
            entries.setdefault(
                text,
                {"recommendation": text, "priority": "Medium", "estimated_impact": "Medium"},
            )

        for rule in rule_matches:
            if not rule.recommendation:
                continue
            priority = rule.severity if rule.severity in PRIORITY_RANK else "Medium"
            entries[rule.recommendation] = {
                "recommendation": rule.recommendation,
                "priority": priority,
                "estimated_impact": IMPACT_BY_PRIORITY.get(priority, "Medium"),
            }

        return sorted(entries.values(), key=lambda entry: PRIORITY_RANK.get(entry["priority"], 2))
