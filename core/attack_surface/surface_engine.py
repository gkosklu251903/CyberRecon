from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.attack_surface.asset_classifier import AssetClassifier
from core.attack_surface.asset_manager import AssetManager, load_attack_surface_config
from core.attack_surface.criticality_analyzer import CriticalityAnalyzer
from core.attack_surface.exposure_analyzer import ExposureAnalyzer
from core.attack_surface.surface_scorer import SurfaceScorer
from core.attack_surface.surface_trend import SurfaceTrend
from models.attack_surface import (
    API,
    DOMAIN,
    ENDPOINT,
    IP,
    PORT,
    SERVICE,
    SUBDOMAIN,
    TECHNOLOGY,
    WEB_APP,
    AttackSurface,
)

TYPE_TO_SUMMARY_KEY = {
    DOMAIN: "domains",
    SUBDOMAIN: "subdomains",
    IP: "ips",
    PORT: "ports",
    SERVICE: "services",
    WEB_APP: "web_apps",
    API: "apis",
    ENDPOINT: "endpoints",
    TECHNOLOGY: "technologies",
}


class AttackSurfaceEngine:
    """Ders 38's top-level orchestrator: Graph (Ders 26) -> Asset Inventory -> Exposure +
    Criticality -> Attack Surface Risk -> Priority Ranking -> Shadow Asset Detection ->
    AttackSurface. Wires AssetManager/ExposureAnalyzer/CriticalityAnalyzer/SurfaceScorer/
    AssetClassifier/SurfaceTrend together - the same "one engine, several single-purpose
    collaborators" shape core/posture/posture_engine.SecurityPostureEngine already uses."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        asset_manager: Optional[AssetManager] = None,
        classifier: Optional[AssetClassifier] = None,
        exposure_analyzer: Optional[ExposureAnalyzer] = None,
        criticality_analyzer: Optional[CriticalityAnalyzer] = None,
        scorer: Optional[SurfaceScorer] = None,
        trend: Optional[SurfaceTrend] = None,
    ) -> None:
        self.config = config if config is not None else load_attack_surface_config()
        self.asset_manager = asset_manager or AssetManager()
        self.classifier = classifier or AssetClassifier(self.config)
        self.exposure_analyzer = exposure_analyzer or ExposureAnalyzer(self.config)
        self.criticality_analyzer = criticality_analyzer or CriticalityAnalyzer(self.config)
        self.scorer = scorer or SurfaceScorer(self.config)
        self.trend = trend or SurfaceTrend(config=self.config)
        self.top_risky_count = self.config.get("top_risky_count", 5)

    def build(
        self, target: str, graph: Optional[Dict[str, Any]] = None, record_trend: bool = False
    ) -> AttackSurface:
        assets, edges = self.asset_manager.build(graph)
        self.exposure_analyzer.analyze(assets)
        self.criticality_analyzer.analyze(assets)
        self.scorer.score_all(assets)

        known, unknown, shadow = self.classifier.classify(assets)

        trend_payload: Dict[str, Any] = {}
        if record_trend:
            self.trend.record_snapshot(target, len(assets))
            trend_payload = self.trend.trend_for(target)

        return AttackSurface(
            target=target,
            assets=assets,
            edges=edges,
            summary=self._summary(assets),
            exposure_summary=self.exposure_analyzer.summary(assets),
            top_risky_assets=self.scorer.rank(assets, limit=self.top_risky_count),
            known_assets=known,
            unknown_assets=unknown,
            shadow_assets=shadow,
            trend=trend_payload,
        )

    def _summary(self, assets: List[Any]) -> Dict[str, int]:
        counts = {key: 0 for key in TYPE_TO_SUMMARY_KEY.values()}
        for asset in assets:
            key = TYPE_TO_SUMMARY_KEY.get(asset.type)
            if key:
                counts[key] += 1
        return counts

    def aggregate_multi_target(self, surfaces: List[AttackSurface]) -> Dict[str, Any]:
        """Item 20's multi-target rollup - "Target A -> 10 assets, Target B -> 17 assets,
        ... Total Attack Surface: 35 assets", same shape
        core/posture/posture_aggregator.PostureAggregator.aggregate already uses for
        multi-target Security Posture."""
        if not surfaces:
            return {"targets": [], "overall": {"total_assets": 0, "targets_scanned": 0}}

        return {
            "targets": [surface.to_dict() for surface in surfaces],
            "overall": {
                "total_assets": sum(len(surface.assets) for surface in surfaces),
                "targets_scanned": len(surfaces),
            },
        }
