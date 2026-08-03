"""Ders 43 item 9 - the Correlation Engine.

The ders explicitly calls this "the most important part" (item 9's five-star rating):
individually a HIGH vulnerability, a HIGH secret, and a MEDIUM privilege indicator are
each worth investigating on their own, but when they land on the *same* asset they
describe one coherent attack path and deserve to be reviewed - and prioritized - together.
This module's only job is grouping: it says nothing about score or priority (that's
core/decision/scoring_engine.py and rules/correlation_rules.py), only "these findings
belong to the same asset".
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

from core.decision.decision_context import DecisionContext
from models.attack_surface import SurfaceAsset
from models.evidence import Evidence
from models.privilege_indicator import PrivilegeIndicator
from models.secret import Secret
from models.vulnerability import VulnerabilityMatch

GLOBAL_ASSET_KEY = "GLOBAL"


@dataclass
class AssetGroup(object):
    """Everything the correlation engine could tie to one asset (or, for
    `GLOBAL_ASSET_KEY`, to the target as a whole when no specific asset applies)."""

    asset_key: str
    asset: Optional[SurfaceAsset] = None
    vulnerabilities: List[VulnerabilityMatch] = field(default_factory=list)
    secrets: List[Secret] = field(default_factory=list)
    privilege_indicators: List[PrivilegeIndicator] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)

    @property
    def finding_categories(self) -> List[str]:
        """The distinct finding *categories* present on this asset - what
        rules/correlation_rules.py counts to decide whether item 9's combined-risk bonus
        applies."""
        categories = []
        if self.vulnerabilities:
            categories.append("VULNERABILITY")
        if self.secrets:
            categories.append("SECRET")
        if self.privilege_indicators:
            categories.append("PRIVILEGE")
        return categories

    @property
    def is_empty(self) -> bool:
        return not (self.vulnerabilities or self.secrets or self.privilege_indicators or self.evidence)


class CorrelationEngine(object):
    def __init__(self, config: Optional[dict] = None) -> None:
        self.config = config or {}

    def correlate(self, context: DecisionContext) -> List[AssetGroup]:
        groups: dict = {}

        def group_for(key: Optional[str]) -> AssetGroup:
            resolved_key = key or GLOBAL_ASSET_KEY
            if resolved_key not in groups:
                groups[resolved_key] = AssetGroup(
                    asset_key=resolved_key, asset=context.asset_for_key(resolved_key)
                )
            return groups[resolved_key]

        # Every known asset gets a (possibly empty) group up front, so asset-level rules
        # (item 15/19) can still fire from exposure/criticality alone even before any
        # finding is attached to it.
        for asset in context.assets:
            group_for(asset.value)

        for match in context.vulnerabilities:
            group_for(match.asset).vulnerabilities.append(match)

        for secret in context.secrets:
            key = context.asset_key_for_location(secret.location) or secret.metadata.get("asset")
            group_for(key).secrets.append(secret)

        for indicator in context.privilege_indicators:
            key = context.asset_key_for_location(indicator.target)
            if key is None and context.asset_for_key(indicator.target):
                key = indicator.target
            group_for(key).privilege_indicators.append(indicator)

        for item in context.evidence:
            group_for(item.related_asset).evidence.append(item)

        return list(groups.values())
