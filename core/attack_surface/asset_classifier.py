from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.attack_surface.asset_manager import load_attack_surface_config
from models.attack_surface import DOMAIN, SUBDOMAIN, SurfaceAsset

DEFAULT_KNOWN_PREFIXES = ["www", "api", "mail", "cdn", "shop", "blog"]
DEFAULT_SHADOW_KEYWORDS = [
    "dev",
    "staging",
    "stage",
    "test",
    "old",
    "backup",
    "bak",
    "temp",
    "uat",
    "demo",
    "beta",
]


class AssetClassifier:
    """Ders 38 item 12: Known Assets / Unknown Assets / Potential Shadow Assets. The scan
    target itself is always Known; a discovered SUBDOMAIN whose first DNS label matches a
    known prefix (www/api/mail/...) is Known, one matching a shadow keyword
    (dev/staging/old/...) is a Potential Shadow Asset, and everything else discovered but
    unrecognized is Unknown - present on the attack surface, but not explicitly expected."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_attack_surface_config()
        self.known_prefixes = [
            prefix.lower() for prefix in self.config.get("known_prefixes", DEFAULT_KNOWN_PREFIXES)
        ]
        self.shadow_keywords = [
            keyword.lower() for keyword in self.config.get("shadow_keywords", DEFAULT_SHADOW_KEYWORDS)
        ]

    def classify(self, assets: List[SurfaceAsset]) -> Tuple[List[str], List[str], List[str]]:
        known: List[str] = []
        unknown: List[str] = []
        shadow: List[str] = []

        for asset in assets:
            if asset.type not in (DOMAIN, SUBDOMAIN):
                continue

            label = self._first_label(asset.value)
            if asset.type == DOMAIN or label in self.known_prefixes:
                known.append(asset.value)
            elif any(keyword in label for keyword in self.shadow_keywords):
                shadow.append(asset.value)
            else:
                unknown.append(asset.value)

        return known, unknown, shadow

    def _first_label(self, hostname: str) -> str:
        return hostname.strip().lower().split(".")[0] if hostname else ""
