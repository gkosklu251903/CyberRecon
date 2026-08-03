"""Ders 43 item 18's Privilege Rules (ties into Ders 42's privilege engine).

A high-confidence indicator in an elevated-path category (SUDO/SUID/CAPABILITY/SERVICE/
CRON/SCHEDULED_TASK) is worth escalating; a low-confidence "potential" indicator with no
corroborating evidence is worth noting but not chasing first - both signals already live
on PrivilegeIndicator.confidence_label/risk_score, so this rule just narrates them.
"""

from __future__ import annotations

from typing import Any, List

from core.decision.rules.base import Rule, RuleMatch, evidence_ids_for, risk_share
from models.evidence import PRIVILEGE_ESCALATION


class PrivilegeRule(Rule):
    rule_id = "R004"
    name = "Privilege Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        if not group.privilege_indicators:
            return []

        weight = context.config.get("scoring", {}).get("weights", {}).get("risk", 0.40)
        share = risk_share(group, "PRIVILEGE")
        top = max(group.privilege_indicators, key=lambda indicator: indicator.risk_score)
        contribution = round(weight * top.risk_score * share)

        category_label = top.category.replace("_", " ").title()
        description = f"{top.severity.title()} privilege escalation indicator ({category_label}, {top.confidence_label.lower()} confidence)"
        remaining = len(group.privilege_indicators) - 1
        if remaining > 0:
            description += f" and {remaining} other indicator(s)"

        return [
            RuleMatch(
                rule_id=self.rule_id,
                description=description,
                contribution=contribution,
                weight=weight,
                evidence_ids=evidence_ids_for(group, PRIVILEGE_ESCALATION),
            )
        ]
