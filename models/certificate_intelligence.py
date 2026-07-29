from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class CertificateIntelligence:
    """Passive intelligence extracted from a TLS certificate (Ders 27 item 4/9): who it
    was issued to/by, how long it's valid, and - most importantly for passive discovery -
    the SAN list, which can reveal hostnames never seen anywhere else in the scan."""

    common_name: Optional[str] = None
    issuer: Optional[str] = None
    san: List[str] = field(default_factory=list)
    valid_from: Optional[str] = None
    valid_until: Optional[str] = None
    fingerprint_sha256: Optional[str] = None
    confidence: float = 0.0
    source: str = "unknown"
    errors: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "common_name": self.common_name,
            "issuer": self.issuer,
            "san": list(self.san),
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "fingerprint_sha256": self.fingerprint_sha256,
            "confidence": self.confidence,
            "source": self.source,
            "errors": self.errors,
        }
