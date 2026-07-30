from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from models.attack_surface import (
    API,
    DOMAIN,
    ENDPOINT,
    EXPOSES,
    HOSTS,
    IP,
    OWNS,
    PORT,
    RESOLVES_TO,
    SERVICE,
    STATUS_ACTIVE,
    SUBDOMAIN,
    TECHNOLOGY,
    WEB_APP,
    SurfaceAsset,
    SurfaceEdge,
)

ATTACK_SURFACE_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "attack_surface.yaml"

# Ders 26's Knowledge Graph node type -> Ders 38's attack-surface asset type. "cms" and
# "framework" both collapse into TECHNOLOGY (item 8 doesn't distinguish a CMS from a
# framework, both are just "what's running here"). Analysis-result node types
# (finding/recommendation/mitre_technique/owasp_category/asn/organization/certificate/cdn/
# authentication) are intentionally excluded - they annotate an asset, they aren't one.
GRAPH_TYPE_TO_ASSET_TYPE = {
    "domain": DOMAIN,
    "subdomain": SUBDOMAIN,
    "ip": IP,
    "port": PORT,
    "service": SERVICE,
    "api": API,
    "endpoint": ENDPOINT,
    "technology": TECHNOLOGY,
    "cms": TECHNOLOGY,
    "framework": TECHNOLOGY,
}

# Graph edge relationship (core/relationship_engine.py's vocabulary) -> Ders 38's asset
# relationship vocabulary (item 3). Anything not listed defaults to OWNS - the safest
# reading for "one asset structurally contains another" edges the graph may add over time.
EDGE_RELATIONSHIP_MAP = {
    "resolves_to": RESOLVES_TO,
    "resolves_to_ptr": RESOLVES_TO,
    "has_subdomain": OWNS,
    "exposes": EXPOSES,
    "runs": EXPOSES,
    "uses": HOSTS,
    "has": OWNS,
}

DEFAULT_FINDING_IMPACT_BONUS_PER_EXTRA = 5
DEFAULT_FINDING_IMPACT_BONUS_CAP = 30


def load_attack_surface_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/attack_surface.yaml. Every caller reads through `.get(..., default)`,
    so a missing key (or the whole file missing) degrades to sane defaults - same
    resilience philosophy as core/posture/posture_analyzer.load_posture_config."""
    resolved_path = path or ATTACK_SURFACE_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


class AssetManager:
    """Ders 38 item 2/3/4: turns the graph core/relationship_engine.py already built for a
    scan (domains/subdomains/IPs/ports/services/technologies/APIs/endpoints, already
    correctly linked) into the attack-surface asset tree - no new data collection, only a
    reshape into SurfaceAsset/SurfaceEdge plus the technology/service/finding rollups
    items 8/9/10 need."""

    def build(self, graph: Optional[Dict[str, Any]]) -> Tuple[List[SurfaceAsset], List[SurfaceEdge]]:
        graph = graph or {}
        nodes: List[Dict[str, Any]] = graph.get("nodes", []) or []
        raw_edges: List[Dict[str, Any]] = graph.get("edges", []) or []

        assets: Dict[str, SurfaceAsset] = {}
        for node in nodes:
            asset_type = GRAPH_TYPE_TO_ASSET_TYPE.get(node.get("type"))
            if asset_type is None:
                continue
            attributes = node.get("attributes") or {}
            assets[node["id"]] = SurfaceAsset(
                id=node["id"],
                type=asset_type,
                value=node.get("name", ""),
                status=attributes.get("status") or STATUS_ACTIVE,
            )

        edges: List[SurfaceEdge] = []
        for raw_edge in raw_edges:
            source_id, target_id = raw_edge.get("source"), raw_edge.get("target")
            source_asset, target_asset = assets.get(source_id), assets.get(target_id)
            if source_asset is None or target_asset is None:
                continue

            relationship = EDGE_RELATIONSHIP_MAP.get(raw_edge.get("relationship"), OWNS)
            edges.append(SurfaceEdge(source=source_id, relationship=relationship, target=target_id))

            if target_asset.parent is None:
                target_asset.parent = source_id

            if relationship == HOSTS and target_asset.type == TECHNOLOGY:
                if target_asset.value not in source_asset.technologies:
                    source_asset.technologies.append(target_asset.value)

        self._aggregate_services(assets, edges)
        self._aggregate_findings(assets, raw_edges, nodes)
        self._synthesize_web_apps(assets, edges)

        return list(assets.values()), edges

    def _aggregate_services(self, assets: Dict[str, SurfaceAsset], edges: List[SurfaceEdge]) -> None:
        """Item 9's IP -> port -> service rollup (e.g. IP.services == ["22/SSH",
        "443/HTTPS"]) - ports carry the network-level exposure, but a dashboard wants the
        service list keyed by the IP a scan actually reported open ports for."""
        for edge in edges:
            port_asset = assets.get(edge.source)
            service_asset = assets.get(edge.target)
            if port_asset is None or service_asset is None:
                continue
            if port_asset.type != PORT or service_asset.type != SERVICE:
                continue

            ip_asset = assets.get(port_asset.parent) if port_asset.parent else None
            entry = f"{port_asset.value}/{service_asset.value}"
            if ip_asset is not None and entry not in ip_asset.services:
                ip_asset.services.append(entry)
            elif entry not in port_asset.services:
                port_asset.services.append(entry)

    def _aggregate_findings(
        self,
        assets: Dict[str, SurfaceAsset],
        raw_edges: List[Dict[str, Any]],
        nodes: List[Dict[str, Any]],
    ) -> None:
        """Item 10's Finding -> Asset link. `has_finding` edges (added by
        core/relationship_engine.RelationshipEngine._add_findings) point from the finding's
        parent asset to the finding node itself; a parent type this module doesn't model as
        an asset (e.g. "authentication") falls back to the root DOMAIN so the finding is
        never silently dropped."""
        finding_by_id = {node["id"]: node for node in nodes if node.get("type") == "finding"}
        root_domain_id = next((asset.id for asset in assets.values() if asset.type == DOMAIN), None)

        for raw_edge in raw_edges:
            if raw_edge.get("relationship") != "has_finding":
                continue
            finding_node = finding_by_id.get(raw_edge.get("target"))
            if finding_node is None:
                continue

            owner = assets.get(raw_edge.get("source")) or assets.get(root_domain_id or "")
            if owner is None:
                continue

            title = finding_node.get("name")
            if title and title not in owner.findings:
                owner.findings.append(title)
            severity = (finding_node.get("attributes") or {}).get("severity", "Info")
            owner.finding_severity_counts[severity] = owner.finding_severity_counts.get(severity, 0) + 1

    def _synthesize_web_apps(self, assets: Dict[str, SurfaceAsset], edges: List[SurfaceEdge]) -> None:
        """Item 1's diagram treats each scanned host as a Web Application, but the scanner
        only ever probes one URL per scan (core/relationship_engine.py adds exactly one
        "domain" node) - so exactly one WEB_APP asset is synthesized per scan, hosted by
        that domain, carrying the same technologies the domain already collected."""
        domain_assets = [asset for asset in assets.values() if asset.type == DOMAIN]
        for domain_asset in domain_assets:
            web_app_id = f"WEB_APP:{domain_asset.value}"
            web_app = SurfaceAsset(
                id=web_app_id,
                type=WEB_APP,
                value=domain_asset.value,
                parent=domain_asset.id,
                status=domain_asset.status,
                technologies=list(domain_asset.technologies),
            )
            assets[web_app_id] = web_app
            edges.append(SurfaceEdge(source=domain_asset.id, relationship=HOSTS, target=web_app_id))
