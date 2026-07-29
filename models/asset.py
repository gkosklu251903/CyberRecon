from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Set

from models.asset_source import AssetSource

ASSET_TYPES = ("domain", "subdomain", "ip", "asn", "certificate", "organization")

STATUS_ACTIVE = "ACTIVE"
STATUS_INACTIVE = "INACTIVE"
STATUS_UNKNOWN = "UNKNOWN"

SCOPE_IN = "IN_SCOPE"
SCOPE_OUT = "OUT_OF_SCOPE"


@dataclass
class Asset:
    """One deduplicated entity in the passive recon inventory (Ders 28 item 2) - a
    domain, subdomain, IP, ASN, certificate, or organization, already normalized so the
    same real-world thing is never counted twice under two different spellings."""

    type: str
    value: str
    sources: Set[AssetSource] = field(default_factory=set)
    confidence: float = 0.0
    confidence_label: str = "Low"
    status: str = STATUS_UNKNOWN
    scope: str = SCOPE_OUT
    attributes: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in ASSET_TYPES:
            raise ValueError(f"Unknown asset type: {self.type!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "value": self.value,
            "sources": sorted(source.name for source in self.sources),
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
            "status": self.status,
            "scope": self.scope,
            "attributes": self.attributes,
        }
