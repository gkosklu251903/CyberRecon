"""Ders 43 item 9/10 - the Correlation Rules.

The engine's headline behaviour: a HIGH vulnerability, a HIGH secret, and a MEDIUM
privilege indicator sitting on the *same* asset are individually HIGH/HIGH/MEDIUM, but
together they describe one coherent attack path (public asset -> vulnerable service ->
exposed credential) and deserve to escalate past any single finding's own priority. This
module computes that bonus once (`correlation_bonus`) so both the rule (for the
explainable reason) and core/decision/decision_engine.py (for the actual risk dimension
fed into scoring) use exactly the same number.
"""

from __future__ import annotations

from typing import Any, List

from core.decision.rules.base import Rule, RuleMatch

DEFAULT_BONUS_PER_EXTRA_CATEGORY = 15
DEFAULT_MAX_BONUS = 30
DEFAULT_MINIMUM_CATEGORIES = 2


def correlation_bonus(group: Any, config: Any) -> int:
    correlation_cfg = (config or {}).get("correlation", {})
    if not correlation_cfg.get("enabled", True):
        return 0

    categories = group.finding_categories
    minimum = correlation_cfg.get("minimum_categories_for_bonus", DEFAULT_MINIMUM_CATEGORIES)
    if len(categories) < minimum:
        return 0

    per_extra = correlation_cfg.get("bonus_per_extra_category", DEFAULT_BONUS_PER_EXTRA_CATEGORY)
    max_bonus = correlation_cfg.get("max_bonus", DEFAULT_MAX_BONUS)
    extra_categories = len(categories) - 1
    return min(max_bonus, per_extra * extra_categories)


class CorrelationRule(Rule):
    rule_id = "R006"
    name = "Correlation Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        bonus = correlation_bonus(group, context.config)
        if bonus <= 0:
            return []

        weight = context.config.get("scoring", {}).get("weights", {}).get("risk", 0.40)
        contribution = round(weight * bonus)
        categories = ", ".join(group.finding_categories)
        return [
            RuleMatch(
                rule_id=self.rule_id,
                description=f"Multiple correlated finding types on the same asset ({categories})",
                contribution=contribution,
                weight=weight,
            )
        ]
