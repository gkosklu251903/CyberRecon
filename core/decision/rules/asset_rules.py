"""Ders 43 item 19's Asset Criticality rules.

A database and a static image server don't deserve the same priority even with
identical findings - Ders 38's CriticalityAnalyzer already scores that (0-100, stored on
SurfaceAsset.criticality); this rule only turns it into an explainable reason.
"""

from __future__ import annotations

from typing import Any, List

from core.decision.rules.base import Rule, RuleMatch

DEFAULT_BANDS = [
    {"min": 80, "label": "CRITICAL"},
    {"min": 60, "label": "HIGH"},
    {"min": 35, "label": "MEDIUM"},
    {"min": 0, "label": "LOW"},
]


def criticality_label(criticality: int, config: Any) -> str:
    bands = (config or {}).get("asset_criticality_bands") or DEFAULT_BANDS
    for band in sorted(bands, key=lambda item: item["min"], reverse=True):
        if criticality >= band["min"]:
            return band["label"]
    return "LOW"


class AssetRule(Rule):
    rule_id = "R005"
    name = "Asset Criticality Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        asset = group.asset
        if asset is None or group.is_empty:
            return []

        weight = context.config.get("scoring", {}).get("weights", {}).get("criticality", 0.20)
        contribution = round(weight * asset.criticality)
        if contribution <= 0:
            return []

        label = criticality_label(asset.criticality, context.config)
        return [
            RuleMatch(
                rule_id=self.rule_id,
                description=f"{label.title()} asset criticality ({asset.value})",
                contribution=contribution,
                weight=weight,
            )
        ]
