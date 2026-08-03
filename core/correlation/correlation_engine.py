from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

from core.correlation.correlation_rules import load_correlation_config, load_dependency_pairs, load_rules
from core.correlation.correlation_scorer import CorrelationScorer
from core.relationship_engine import CATEGORY_TO_NODE_TYPE
from core.risk.risk_factors import RiskFactorCalculator
from models.asset_relationship import (
    DEPENDENCY,
    HISTORICAL,
    RELATED_FINDING,
    SAME_ASSET,
    SAME_CATEGORY,
    SAME_ENDPOINT,
    SAME_SERVICE,
    SAME_TECHNOLOGY,
    AssetRelationship,
)
from models.correlation_result import CorrelationResult
from models.finding_lifecycle import STATUS_ACTIVE, STATUS_PERSISTENT, FindingLifecycle

# Categories that stand in for "the same detected technology stack" (item 6's
# SAME_TECHNOLOGY example: two findings both about WordPress). Kept separate from
# CATEGORY_TO_NODE_TYPE's asset grouping since a CMS finding and a TechFingerprint finding
# are different assets ("cms" vs "technology" nodes) but still the same underlying stack.
TECHNOLOGY_CATEGORIES = {"CMS", "TechFingerprint"}


class AssetFindingCorrelationEngine:
    """Ders 33's structural correlation layer: groups a scan's findings by the asset they
    sit on (reusing core/relationship_engine.CATEGORY_TO_NODE_TYPE - the same grouping the
    Knowledge Graph already uses, item 11), detects every configured relationship type
    between them, and produces one CorrelationResult per asset combining that with Ders 31's
    condition-chain correlations (`condition_correlations`) and Ders 32's finding lifecycles
    (`lifecycles`) for historical persistence."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        scorer: Optional[CorrelationScorer] = None,
        risk_factor_calculator: Optional[RiskFactorCalculator] = None,
    ) -> None:
        self.config = config if config is not None else load_correlation_config()
        self.rules = load_rules(self.config)
        self.dependency_pairs = load_dependency_pairs(self.config)
        self.scorer = scorer or CorrelationScorer(self.config)
        self.risk_factors = risk_factor_calculator or RiskFactorCalculator()
        self.asset_criticality_max = self.risk_factors.weights.get("asset_criticality", 15)

    def correlate(
        self,
        findings: List[Dict[str, Any]],
        target: str = "target",
        condition_correlations: Optional[List[Dict[str, Any]]] = None,
        lifecycles: Optional[List[FindingLifecycle]] = None,
    ) -> List[CorrelationResult]:
        condition_correlations = condition_correlations or []
        lifecycle_by_title = {lifecycle.title: lifecycle for lifecycle in (lifecycles or [])}

        groups, asset_key_by_title = self._group_by_asset(findings)
        relationships_by_asset: Dict[str, List[AssetRelationship]] = {key: [] for key in groups}

        self._detect_same_asset(groups, relationships_by_asset)
        self._detect_same_category(groups, relationships_by_asset)
        self._detect_cross_cutting(findings, asset_key_by_title, relationships_by_asset)
        self._detect_dependency(findings, asset_key_by_title, relationships_by_asset)
        self._detect_related_finding(condition_correlations, asset_key_by_title, relationships_by_asset)
        self._detect_historical(groups, lifecycle_by_title, relationships_by_asset)

        results: List[CorrelationResult] = []
        for asset_key, group_findings in groups.items():
            correlations = relationships_by_asset.get(asset_key, [])
            correlation_score = self.scorer.correlation_score(correlations)
            finding_risk_score = max(
                (finding.get("risk", {}) or {}).get("score", 0) for finding in group_findings
            )
            historical_percent = max(
                (
                    self.scorer.historical_percent_for_status(lifecycle_by_title[finding["title"]].status)
                    for finding in group_findings
                    if finding.get("title") in lifecycle_by_title
                ),
                default=0,
            )
            asset_criticality_points = max(
                (self.risk_factors.asset_criticality_factor(finding).points for finding in group_findings),
                default=0,
            )
            asset_criticality_ratio = (
                asset_criticality_points / self.asset_criticality_max if self.asset_criticality_max else 0
            )

            priority_score = self.scorer.combine(
                finding_risk_score, correlation_score, historical_percent, asset_criticality_ratio
            )
            priority = self.scorer.priority_for(priority_score)

            results.append(
                CorrelationResult(
                    asset=self._asset_label(target, asset_key),
                    findings=group_findings,
                    correlations=correlations,
                    correlation_score=correlation_score,
                    priority=priority,
                    historical_summary=self._historical_summary(group_findings, lifecycle_by_title),
                )
            )

        results.sort(key=lambda result: result.correlation_score, reverse=True)
        return results

    def _asset_label(self, target: str, node_type: str) -> str:
        return target if node_type == "domain" else f"{target} [{node_type}]"

    def _group_by_asset(
        self, findings: List[Dict[str, Any]]
    ) -> tuple[Dict[str, List[Dict[str, Any]]], Dict[str, str]]:
        groups: Dict[str, List[Dict[str, Any]]] = {}
        asset_key_by_title: Dict[str, str] = {}
        for finding in findings:
            title = finding.get("title")
            if not title:
                continue
            asset_key = CATEGORY_TO_NODE_TYPE.get(finding.get("category") or "", "domain")
            groups.setdefault(asset_key, []).append(finding)
            asset_key_by_title[title] = asset_key
        return groups, asset_key_by_title

    def _rule(self, correlation_type: str) -> Optional[Any]:
        return self.rules.get(correlation_type)

    def _make(self, correlation_type: str, titles: List[str]) -> Optional[AssetRelationship]:
        rule = self._rule(correlation_type)
        if rule is None or not titles:
            return None
        return AssetRelationship(
            type=correlation_type,
            label=rule.label,
            confidence=rule.confidence,
            weight=rule.weight,
            finding_titles=titles,
        )

    def _relevant_assets(self, titles: List[str], asset_key_by_title: Dict[str, str]) -> Set[str]:
        return {asset_key_by_title[title] for title in titles if title in asset_key_by_title}

    def _attach(
        self,
        relationships_by_asset: Dict[str, List[AssetRelationship]],
        asset_keys: Set[str],
        relationship: Optional[AssetRelationship],
    ) -> None:
        if relationship is None:
            return
        for asset_key in asset_keys:
            relationships_by_asset.setdefault(asset_key, []).append(relationship)

    def _detect_same_asset(
        self,
        groups: Dict[str, List[Dict[str, Any]]],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        for asset_key, group_findings in groups.items():
            if len(group_findings) < 2:
                continue
            titles = [finding["title"] for finding in group_findings]
            self._attach(relationships_by_asset, {asset_key}, self._make(SAME_ASSET, titles))

    def _detect_same_category(
        self,
        groups: Dict[str, List[Dict[str, Any]]],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        for asset_key, group_findings in groups.items():
            by_category: Dict[str, List[str]] = {}
            for finding in group_findings:
                by_category.setdefault(finding.get("category") or "Unknown", []).append(finding["title"])
            for titles in by_category.values():
                if len(titles) >= 2:
                    self._attach(relationships_by_asset, {asset_key}, self._make(SAME_CATEGORY, titles))

    def _detect_cross_cutting(
        self,
        findings: List[Dict[str, Any]],
        asset_key_by_title: Dict[str, str],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        """SAME_TECHNOLOGY/SAME_ENDPOINT/SAME_SERVICE (item 6) can span more than one
        asset grouping (e.g. a CMS finding and a TechFingerprint finding are different
        asset buckets but the same underlying stack), so these are detected across all
        of this scan's findings rather than within one asset group."""
        by_category: Dict[str, List[str]] = {}
        for finding in findings:
            title = finding.get("title")
            if title:
                by_category.setdefault(finding.get("category") or "Unknown", []).append(title)

        technology_titles = [
            title for category in TECHNOLOGY_CATEGORIES for title in by_category.get(category, [])
        ]
        if len(technology_titles) >= 2:
            relationship = self._make(SAME_TECHNOLOGY, technology_titles)
            self._attach(
                relationships_by_asset,
                self._relevant_assets(technology_titles, asset_key_by_title),
                relationship,
            )

        endpoint_titles = by_category.get("API", [])
        if len(endpoint_titles) >= 2:
            relationship = self._make(SAME_ENDPOINT, endpoint_titles)
            self._attach(
                relationships_by_asset,
                self._relevant_assets(endpoint_titles, asset_key_by_title),
                relationship,
            )

        service_titles = by_category.get("Service", [])
        if len(service_titles) >= 2:
            relationship = self._make(SAME_SERVICE, service_titles)
            self._attach(
                relationships_by_asset,
                self._relevant_assets(service_titles, asset_key_by_title),
                relationship,
            )

    def _detect_dependency(
        self,
        findings: List[Dict[str, Any]],
        asset_key_by_title: Dict[str, str],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        by_category: Dict[str, List[str]] = {}
        for finding in findings:
            title = finding.get("title")
            if title:
                by_category.setdefault(finding.get("category") or "Unknown", []).append(title)

        for pair in self.dependency_pairs:
            depends_on_titles = by_category.get(pair["depends_on"], [])
            requires_titles = by_category.get(pair["requires"], [])
            if depends_on_titles and requires_titles:
                titles = depends_on_titles + requires_titles
                relationship = self._make(DEPENDENCY, titles)
                self._attach(
                    relationships_by_asset, self._relevant_assets(titles, asset_key_by_title), relationship
                )

    def _detect_related_finding(
        self,
        condition_correlations: List[Dict[str, Any]],
        asset_key_by_title: Dict[str, str],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        """Ders 31's condition-chain correlations (a finding of category A + a finding of
        category B match a known bad combination) become RELATED_FINDING relationships
        here (item 2) - the two ders are complementary, not duplicated: Ders 31 decides
        *whether* findings correlate, this only re-labels an already-decided chain for the
        asset-level view."""
        for chain in condition_correlations:
            titles = chain.get("finding_titles") or []
            if len(titles) < 2:
                continue
            relationship = self._make(RELATED_FINDING, titles)
            self._attach(
                relationships_by_asset, self._relevant_assets(titles, asset_key_by_title), relationship
            )

    def _detect_historical(
        self,
        groups: Dict[str, List[Dict[str, Any]]],
        lifecycle_by_title: Dict[str, FindingLifecycle],
        relationships_by_asset: Dict[str, List[AssetRelationship]],
    ) -> None:
        for asset_key, group_findings in groups.items():
            persisting_titles = [
                finding["title"]
                for finding in group_findings
                if lifecycle_by_title.get(finding["title"], None)
                and lifecycle_by_title[finding["title"]].status in (STATUS_ACTIVE, STATUS_PERSISTENT)
            ]
            if persisting_titles:
                self._attach(relationships_by_asset, {asset_key}, self._make(HISTORICAL, persisting_titles))

    def _historical_summary(
        self, group_findings: List[Dict[str, Any]], lifecycle_by_title: Dict[str, FindingLifecycle]
    ) -> Dict[str, int]:
        summary = {"new": 0, "active": 0, "persistent": 0}
        for finding in group_findings:
            lifecycle = lifecycle_by_title.get(finding.get("title"))
            if lifecycle is None:
                summary["new"] += 1
            elif lifecycle.status == STATUS_PERSISTENT:
                summary["persistent"] += 1
            elif lifecycle.status == STATUS_ACTIVE:
                summary["active"] += 1
            else:
                summary["new"] += 1
        return summary
