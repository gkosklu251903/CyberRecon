"""Ders 43 item 24 - DecisionContext.

Every other engine's output arrives in its own shape (VulnerabilityMatch, Secret,
PrivilegeIndicator, SurfaceAsset, Evidence, ...). Rather than passing each one as a
separate positional argument through the whole decision pipeline (correlation, rules,
scoring, explanation, action planning), they're bundled once into a single
DecisionContext so a new collaborator can pull only what it needs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from models.attack_surface import AttackSurface, SurfaceAsset
from models.evidence import Evidence
from models.privilege_indicator import PrivilegeIndicator
from models.secret import Secret
from models.vulnerability import VulnerabilityMatch


@dataclass
class DecisionContext(object):
    """Item 24's DecisionContext model."""

    target: str
    assets: List[SurfaceAsset] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    vulnerabilities: List[VulnerabilityMatch] = field(default_factory=list)
    secrets: List[Secret] = field(default_factory=list)
    privilege_indicators: List[PrivilegeIndicator] = field(default_factory=list)
    technologies: List[str] = field(default_factory=list)
    attack_surface: Optional[AttackSurface] = None
    ctf_progress: Dict[str, Any] = field(default_factory=dict)
    config: Dict[str, Any] = field(default_factory=dict)

    def asset_for_key(self, key: Optional[str]) -> Optional[SurfaceAsset]:
        """Resolves an asset-group key (an asset's `value`, e.g. "api.example.com" or
        "192.168.1.10:22") back to its SurfaceAsset, so rules can read exposure/
        criticality without re-searching `self.assets` themselves."""
        if not key:
            return None
        for asset in self.assets:
            if asset.value == key:
                return asset
        return None

    def asset_key_for_location(self, location: Optional[str]) -> Optional[str]:
        """Secrets/privilege indicators don't carry a direct asset reference (item 3's
        Evidence does, via `related_asset`, but Secret/PrivilegeIndicator predate that
        convention) - this matches a free-text `location`/`target` string against known
        asset values by substring, the same best-effort correlation
        core/ctf/evidence_manager.py already relies on for cross-engine linking."""
        if not location:
            return None
        candidates = [asset for asset in self.assets if asset.value and asset.value in location]
        if not candidates:
            return None
        # Longest match wins (e.g. "api.example.com" over "example.com").
        return max(candidates, key=lambda asset: len(asset.value)).value
