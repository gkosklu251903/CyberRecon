from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.attack_surface.asset_manager import load_attack_surface_config
from models.attack_surface import SurfaceAsset

DEFAULT_TYPE_BASE = {
    "DOMAIN": 50,
    "SUBDOMAIN": 40,
    "IP": 30,
    "PORT": 20,
    "SERVICE": 30,
    "WEB_APP": 60,
    "API": 70,
    "ENDPOINT": 50,
    "TECHNOLOGY": 20,
}

DEFAULT_KEYWORDS = {
    "critical": {
        "score": 100,
        "values": ["admin", "payment", "billing", "database", "db", "secret", "vault"],
    },
    "high": {"score": 80, "values": ["api", "auth", "login", "account", "internal", "vpn"]},
    "medium": {"score": 60, "values": ["mail", "smtp", "backup"]},
}


class CriticalityAnalyzer:
    """Ders 38 item 6: how much this asset matters to the business, independent of how
    exposed it is (item 6's worked example - a Public Blog and a Public Admin API can
    share the same exposure but very different criticality). Every asset starts at its
    type's baseline (config/attack_surface.yaml's `criticality_type_base`); a keyword match
    against the asset's own value can only raise that baseline, never lower it - a
    "backup.example.com" IP address doesn't stop being an IP just because its hostname
    sibling looks sensitive."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_attack_surface_config()
        self.type_base: Dict[str, int] = self.config.get("criticality_type_base", DEFAULT_TYPE_BASE)
        self.keywords: Dict[str, Dict[str, Any]] = self.config.get("criticality_keywords", DEFAULT_KEYWORDS)

    def analyze(self, assets: List[SurfaceAsset]) -> None:
        for asset in assets:
            base = self.type_base.get(asset.type, 0)
            asset.criticality = max(base, self._keyword_score(asset.value))

    def _keyword_score(self, value: str) -> int:
        haystack = (value or "").lower()
        best = 0
        for tier in self.keywords.values():
            if any(keyword in haystack for keyword in tier.get("values", [])):
                best = max(best, tier.get("score", 0))
        return best
