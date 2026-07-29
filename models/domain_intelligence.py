from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PassiveSubdomain:
    """One hostname surfaced by a passive source - DNS records or certificate SAN entries
    - rather than active brute-force (Ders 27 item 8, explicitly *not* brute-force)."""

    hostname: str
    source: str
    confidence: float
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hostname": self.hostname,
            "source": self.source,
            "confidence": self.confidence,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


@dataclass
class DomainIntelligence:
    """Passive intelligence rolled up at the domain level (Ders 27 item 7): registrar/
    nameservers plus the passive subdomains collected from DNS and certificate sources."""

    domain: str
    registrar: Optional[str] = None
    nameservers: List[str] = field(default_factory=list)
    passive_subdomains: List[PassiveSubdomain] = field(default_factory=list)
    confidence: float = 0.0
    source: str = "unknown"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "registrar": self.registrar,
            "nameservers": list(self.nameservers),
            "passive_subdomains": [entry.to_dict() for entry in self.passive_subdomains],
            "confidence": self.confidence,
            "source": self.source,
        }
