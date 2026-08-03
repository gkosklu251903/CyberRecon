"""Ders 43 item 17's Secret Rules (ties into Ders 40's secret engine).

An exposed API key on a production asset should outrank a low-confidence random string
that merely *looks* like a secret - both are already captured upstream by Secret's own
confidence/severity/risk_score, so here too the rule only narrates the worst secret on
this asset-group rather than re-deriving its risk.
"""

from __future__ import annotations

from typing import Any, List

from core.decision.rules.base import Rule, RuleMatch, evidence_ids_for, risk_share
from models.evidence import SECRET


class SecretRule(Rule):
    rule_id = "R003"
    name = "Secret Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        if not group.secrets:
            return []

        weight = context.config.get("scoring", {}).get("weights", {}).get("risk", 0.40)
        share = risk_share(group, "SECRET")
        top = max(group.secrets, key=lambda secret: secret.risk_score)
        contribution = round(weight * top.risk_score * share)

        type_label = top.type.replace("_", " ").title()
        description = f"Exposed {type_label} ({top.confidence_label.lower()} confidence)"
        remaining = len(group.secrets) - 1
        if remaining > 0:
            description += f" and {remaining} other secret(s)"

        return [
            RuleMatch(
                rule_id=self.rule_id,
                description=description,
                contribution=contribution,
                weight=weight,
                evidence_ids=evidence_ids_for(group, SECRET),
            )
        ]
