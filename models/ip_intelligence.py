from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class IPIntelligence:
    """Passive intelligence about a single IP (Ders 27 item 1/2/6): who announces it
    (ASN/organization), where it PTR-resolves, and what category of infrastructure it
    looks like (hosting/cloud/ISP/datacenter/residential/unknown)."""

    address: str
    asn: Optional[str] = None
    organization: Optional[str] = None
    country: Optional[str] = None
    network: Optional[str] = None
    isp: Optional[str] = None
    hosting_type: str = "Unknown"
    reverse_dns: Optional[str] = None
    confidence: float = 0.0
    source: str = "unknown"
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "address": self.address,
            "asn": self.asn,
            "organization": self.organization,
            "country": self.country,
            "network": self.network,
            "isp": self.isp,
            "hosting_type": self.hosting_type,
            "reverse_dns": self.reverse_dns,
            "confidence": self.confidence,
            "source": self.source,
            "evidence": list(self.evidence),
        }
