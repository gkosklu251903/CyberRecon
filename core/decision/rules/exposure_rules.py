"""Ders 43 item 15's Exposure Rules.

Internet-facing + something worth reviewing -> raise priority. Internal-only + nothing
above LOW -> lower it. Exposure on its own (a public asset with zero findings) says
nothing yet, so this rule only fires once the asset-group actually has a finding to
weigh.
"""

from __future__ import annotations

from typing import Any, List

from core.decision.rules.base import Rule, RuleMatch
from models.attack_surface import EXPOSURE_EXTERNAL, EXPOSURE_INTERNAL, EXPOSURE_PUBLIC


class ExposureRule(Rule):
    rule_id = "R001"
    name = "Exposure Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        asset = group.asset
        if asset is None or group.is_empty:
            return []

        weight = context.config.get("scoring", {}).get("weights", {}).get("exposure", 0.20)

        if asset.exposure_class in (EXPOSURE_PUBLIC, EXPOSURE_EXTERNAL):
            label = "Internet-facing" if asset.exposure_class == EXPOSURE_PUBLIC else "Externally reachable"
            contribution = round(weight * asset.exposure)
            if contribution <= 0:
                return []
            return [
                RuleMatch(
                    rule_id=self.rule_id,
                    description=f"{label} asset ({asset.value})",
                    contribution=contribution,
                    weight=weight,
                )
            ]

        if asset.exposure_class == EXPOSURE_INTERNAL and self._only_low_risk(group):
            return [
                RuleMatch(
                    rule_id=self.rule_id,
                    description=f"Internal-only asset with no more than low-risk findings ({asset.value})",
                    contribution=-10,
                    weight=weight,
                )
            ]

        return []

    @staticmethod
    def _only_low_risk(group: Any) -> bool:
        risk_levels = (
            [match.risk_level for match in group.vulnerabilities]
            + [secret.risk_level for secret in group.secrets]
            + [indicator.risk_level for indicator in group.privilege_indicators]
        )
        return bool(risk_levels) and all(level == "LOW" for level in risk_levels)
