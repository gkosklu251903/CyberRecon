from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.attack_surface.asset_manager import load_attack_surface_config
from models.attack_surface import EXPOSURE_UNKNOWN, SurfaceAsset

DEFAULT_EXPOSURE_WEIGHTS = {"PUBLIC": 100, "EXTERNAL": 80, "INTERNAL": 40, "UNKNOWN": 20}
DEFAULT_EXPOSURE_CLASS_BY_TYPE: Dict[str, str] = {}
DEFAULT_EXPOSURE_BANDS = [
    {"min": 80, "label": "high"},
    {"min": 40, "label": "medium"},
    {"min": 0, "label": "low"},
]


class ExposureAnalyzer:
    """Ders 38 item 5: how exposed to the outside each asset is. A passive external recon
    tool never observes a real "internal" network, so the exposure *class* is a config-
    driven default per asset type (config/attack_surface.yaml's `exposure_class_by_type`),
    not something re-derived from network_report on every asset - the same "config over
    code" philosophy core/risk/risk_factors.classify_exposure already uses for the whole
    scan's exposure verdict."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_attack_surface_config()
        self.weights: Dict[str, int] = self.config.get("exposure_weights", DEFAULT_EXPOSURE_WEIGHTS)
        self.class_by_type: Dict[str, str] = self.config.get(
            "exposure_class_by_type", DEFAULT_EXPOSURE_CLASS_BY_TYPE
        )
        self.bands: List[Dict[str, Any]] = self.config.get("exposure_bands", DEFAULT_EXPOSURE_BANDS)

    def analyze(self, assets: List[SurfaceAsset]) -> None:
        for asset in assets:
            asset.exposure_class = self.class_by_type.get(asset.type, EXPOSURE_UNKNOWN)
            asset.exposure = self.weights.get(asset.exposure_class, self.weights.get(EXPOSURE_UNKNOWN, 0))

    def band_for(self, exposure_score: int) -> str:
        for band in self.bands:
            if exposure_score >= band["min"]:
                return band["label"]
        return self.bands[-1]["label"]

    def summary(self, assets: List[SurfaceAsset]) -> Dict[str, int]:
        """Item 19's CLI "Exposure: High/Medium/Low" counts."""
        counts = {band["label"]: 0 for band in self.bands}
        for asset in assets:
            counts[self.band_for(asset.exposure)] = counts.get(self.band_for(asset.exposure), 0) + 1
        return counts
