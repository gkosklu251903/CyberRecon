from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Ders 38's asset vocabulary - deliberately its own small model rather than reusing
# models/asset.py (Ders 28's passive-recon inventory: domain/subdomain/ip/asn/certificate/
# organization, deduplicated but flat) or models/graph_node.NODE_TYPES (Ders 26's full
# Knowledge Graph, which also carries analysis-result nodes like finding/recommendation/
# mitre_technique). This module is the attack-surface-only tree built on top of that
# graph: every asset here traces back to a graph node core/relationship_engine.py already
# built, just reshaped with exposure/criticality/risk scoring Ders 38 adds on top.
DOMAIN = "DOMAIN"
SUBDOMAIN = "SUBDOMAIN"
IP = "IP"
PORT = "PORT"
SERVICE = "SERVICE"
WEB_APP = "WEB_APP"
API = "API"
ENDPOINT = "ENDPOINT"
TECHNOLOGY = "TECHNOLOGY"

ASSET_TYPES = (DOMAIN, SUBDOMAIN, IP, PORT, SERVICE, WEB_APP, API, ENDPOINT, TECHNOLOGY)

# Item 3's asset relationship vocabulary (example.com --owns--> api.example.com,
# --resolves_to--> 192.168.x.x, --hosts--> Web Application; api.example.com --exposes-->
# 443). A relationship *type*, distinct from models/asset_relationship.AssetRelationship
# (Ders 33's finding-to-finding correlation edges) which this module never touches.
OWNS = "OWNS"
RESOLVES_TO = "RESOLVES_TO"
HOSTS = "HOSTS"
EXPOSES = "EXPOSES"

EDGE_TYPES = (OWNS, RESOLVES_TO, HOSTS, EXPOSES)

# Item 13's lifecycle states - the attack-surface equivalent of models/finding_lifecycle.py,
# tracked scan-by-scan by core/attack_surface/surface_trend.py.
STATUS_ACTIVE = "ACTIVE"
STATUS_INACTIVE = "INACTIVE"
STATUS_NEW = "NEW"
STATUS_DISAPPEARED = "DISAPPEARED"

# Item 5's exposure classes (Public Internet/External/Internal/Unknown), scored by
# core/attack_surface/exposure_analyzer.py against config/attack_surface.yaml's weights.
EXPOSURE_PUBLIC = "PUBLIC"
EXPOSURE_EXTERNAL = "EXTERNAL"
EXPOSURE_INTERNAL = "INTERNAL"
EXPOSURE_UNKNOWN = "UNKNOWN"

# Item 12's known/unknown/shadow classification, assigned by
# core/attack_surface/asset_classifier.py.
KNOWN = "KNOWN"
UNKNOWN_ASSET = "UNKNOWN"
SHADOW = "SHADOW"


@dataclass
class SurfaceAsset:
    """Item 2's Asset model - one node in the attack surface tree. `parent` is the owning
    asset's id (e.g. a PORT's parent is its IP), letting a dashboard render the tree in
    item 1's diagram without a second lookup structure. `exposure`/`criticality`/`risk_score`
    start at 0 and are filled in by ExposureAnalyzer/CriticalityAnalyzer/SurfaceScorer -
    AssetManager only knows *what* exists, not how risky it is."""

    id: str
    type: str
    value: str
    parent: Optional[str] = None
    status: str = STATUS_ACTIVE
    exposure: int = 0
    exposure_class: str = EXPOSURE_UNKNOWN
    criticality: int = 0
    risk_score: int = 0
    risk_level: str = "LOW"
    technologies: List[str] = field(default_factory=list)
    services: List[str] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    finding_severity_counts: Dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in ASSET_TYPES:
            raise ValueError(f"Unknown attack surface asset type: {self.type!r}")

    @property
    def finding_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "value": self.value,
            "parent": self.parent,
            "status": self.status,
            "exposure": self.exposure,
            "exposure_class": self.exposure_class,
            "criticality": self.criticality,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "technologies": list(self.technologies),
            "services": list(self.services),
            "findings": list(self.findings),
            "finding_count": self.finding_count,
            "finding_severity_counts": dict(self.finding_severity_counts),
        }


@dataclass(frozen=True)
class SurfaceEdge:
    """Item 3's asset relationship edge (OWNS/RESOLVES_TO/HOSTS/EXPOSES)."""

    source: str
    relationship: str
    target: str

    def __post_init__(self) -> None:
        if self.relationship not in EDGE_TYPES:
            raise ValueError(f"Unknown attack surface edge type: {self.relationship!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "relationship": self.relationship, "target": self.target}


@dataclass
class AttackSurface:
    """Item 17's top-level per-target model - assets + edges (item 4's graph) plus the
    summary counts, exposure breakdown, priority ranking (item 11), and known/unknown/
    shadow classification (item 12) core/attack_surface/surface_engine.py computes from
    them. One instance per scanned target, the attack-surface equivalent of
    models/security_posture.SecurityPosture."""

    target: str
    assets: List[SurfaceAsset] = field(default_factory=list)
    edges: List[SurfaceEdge] = field(default_factory=list)
    summary: Dict[str, int] = field(default_factory=dict)
    exposure_summary: Dict[str, int] = field(default_factory=dict)
    top_risky_assets: List[Dict[str, Any]] = field(default_factory=list)
    known_assets: List[str] = field(default_factory=list)
    unknown_assets: List[str] = field(default_factory=list)
    shadow_assets: List[str] = field(default_factory=list)
    trend: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "attack_surface": {
                "total_assets": len(self.assets),
                **self.summary,
            },
            "exposure": dict(self.exposure_summary),
            "top_risky_assets": list(self.top_risky_assets),
            "shadow_assets": {
                "known": list(self.known_assets),
                "unknown": list(self.unknown_assets),
                "shadow": list(self.shadow_assets),
            },
            "trend": dict(self.trend),
            "assets": [asset.to_dict() for asset in self.assets],
            "edges": [edge.to_dict() for edge in self.edges],
        }
