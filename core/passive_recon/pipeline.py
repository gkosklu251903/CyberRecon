from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.passive_recon.collector import PassiveReconCollector
from core.passive_recon.confidence import AssetConfidenceCalculator
from core.passive_recon.deduplicator import AssetDeduplicator
from core.passive_recon.normalizer import AssetNormalizer
from core.passive_recon.scope_manager import ScopeConfig, ScopeManager
from models.asset import SCOPE_IN, SCOPE_OUT, STATUS_ACTIVE, STATUS_UNKNOWN, Asset

# Asset.type -> the plural bucket it's grouped under in the report (Ders 28 item 13's
# JSON shape).
ASSET_TYPE_TO_GROUP = {
    "domain": "domains",
    "subdomain": "subdomains",
    "ip": "ips",
    "asn": "asns",
    "certificate": "certificates",
    "organization": "organizations",
}

EMPTY_PASSIVE_RECON_REPORT: Dict[str, Any] = {
    "target": "",
    "assets": {group: [] for group in ASSET_TYPE_TO_GROUP.values()},
    "summary": {
        "total_assets": 0,
        "domains": 0,
        "subdomains": 0,
        "ips": 0,
        "asns": 0,
        "certificates": 0,
        "organizations": 0,
        "in_scope": 0,
        "out_of_scope": 0,
    },
}


class PassiveReconPipeline:
    """Ders 28's end-to-end flow: Collect -> Normalize -> Deduplicate -> Score
    (confidence) -> Scope -> Report. Consumes only data the scan already gathered
    passively (NetworkDiscovery + ThreatIntelEngine) - it issues no requests of its own,
    so running this pipeline can never turn a scan more "active"."""

    def __init__(
        self,
        collector: Optional[PassiveReconCollector] = None,
        normalizer: Optional[AssetNormalizer] = None,
        deduplicator: Optional[AssetDeduplicator] = None,
        confidence_calculator: Optional[AssetConfidenceCalculator] = None,
    ) -> None:
        self.collector = collector or PassiveReconCollector()
        self.normalizer = normalizer or AssetNormalizer()
        self.deduplicator = deduplicator or AssetDeduplicator()
        self.confidence_calculator = confidence_calculator or AssetConfidenceCalculator()

    def run(
        self,
        target_domain: str,
        network_report: Dict[str, Any],
        threat_intel_report: Dict[str, Any],
        scope_config: Optional[ScopeConfig] = None,
        primary_target_active: Optional[bool] = None,
    ) -> Dict[str, Any]:
        normalized_target = self.normalizer.normalize("domain", target_domain)
        if not normalized_target:
            return {**EMPTY_PASSIVE_RECON_REPORT, "target": target_domain}

        raw_assets = self.collector.collect(normalized_target, network_report, threat_intel_report)

        normalized_entries = []
        for raw in raw_assets:
            value = self.normalizer.normalize(raw.type, raw.value)
            if not value:
                continue
            asset_type = raw.type
            # A hostname that *is* the scanned target is the Domain, not one of its
            # Subdomains, no matter which source (e.g. certificate SAN) surfaced it.
            if asset_type == "subdomain" and value == normalized_target:
                asset_type = "domain"
            normalized_entries.append((asset_type, value, raw.source, raw.attributes))

        assets = self.deduplicator.deduplicate(normalized_entries)
        scope_manager = self._build_scope_manager(normalized_target, scope_config)

        for asset in assets:
            confidence, label = self.confidence_calculator.score(len(asset.sources))
            asset.confidence = confidence
            asset.confidence_label = label
            asset.scope = self._scope_for(asset, scope_manager)
            asset.status = self._status_for(asset, normalized_target, primary_target_active)

        return self._build_report(target_domain, assets)

    def _build_scope_manager(
        self, normalized_target: str, scope_config: Optional[ScopeConfig]
    ) -> ScopeManager:
        config = scope_config or ScopeConfig()
        allowed = list(config.allowed_domains)
        if normalized_target not in allowed:
            allowed = [normalized_target] + allowed
        return ScopeManager(ScopeConfig(allowed_domains=allowed, allow_subdomains=config.allow_subdomains))

    def _scope_for(self, asset: Asset, scope_manager: ScopeManager) -> str:
        if asset.type in ("domain", "subdomain"):
            return scope_manager.classify(asset.value)
        # IPs/ASNs/certificates/organizations have no domain-shaped value to check against
        # allowed_domains - they were only collected because they're already tied to an
        # in-scope hostname's own DNS/threat-intel chain.
        return SCOPE_IN

    def _status_for(self, asset: Asset, normalized_target: str, primary_target_active: Optional[bool]) -> str:
        if asset.type == "domain" and asset.value == normalized_target and primary_target_active:
            return STATUS_ACTIVE
        # Nothing else here was actively probed - passive discovery alone never proves
        # an asset is currently reachable (Ders 28 item 7).
        return STATUS_UNKNOWN

    def _build_report(self, target: str, assets: List[Asset]) -> Dict[str, Any]:
        grouped: Dict[str, List[Dict[str, Any]]] = {group: [] for group in ASSET_TYPE_TO_GROUP.values()}
        for asset in assets:
            grouped[ASSET_TYPE_TO_GROUP[asset.type]].append(asset.to_dict())

        in_scope = sum(1 for asset in assets if asset.scope == SCOPE_IN)
        out_of_scope = sum(1 for asset in assets if asset.scope == SCOPE_OUT)

        return {
            "target": target,
            "assets": grouped,
            "summary": {
                "total_assets": len(assets),
                "domains": len(grouped["domains"]),
                "subdomains": len(grouped["subdomains"]),
                "ips": len(grouped["ips"]),
                "asns": len(grouped["asns"]),
                "certificates": len(grouped["certificates"]),
                "organizations": len(grouped["organizations"]),
                "in_scope": in_scope,
                "out_of_scope": out_of_scope,
            },
        }
