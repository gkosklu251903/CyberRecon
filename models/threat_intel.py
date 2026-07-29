from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

DEFAULT_TTL_HOURS = 24


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ThreatIntelResult:
    """Envelope around one provider lookup (Ders 27 items 13/14): the raw value plus
    confidence/source/freshness metadata, independent of what kind of indicator (IP,
    ASN, certificate, ...) the value describes."""

    value: Dict[str, Any]
    confidence: float
    source: str
    collected_at: datetime = field(default_factory=utc_now)
    expires_at: Optional[datetime] = None
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None

    def __post_init__(self) -> None:
        if self.first_seen is None:
            self.first_seen = self.collected_at
        if self.last_seen is None:
            self.last_seen = self.collected_at
        if self.expires_at is None:
            self.expires_at = self.collected_at + timedelta(hours=DEFAULT_TTL_HOURS)

    def to_dict(self) -> Dict[str, Any]:
        return {
            **self.value,
            "confidence": self.confidence,
            "source": self.source,
            "collected_at": self.collected_at.isoformat(),
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


EMPTY_THREAT_INTEL_REPORT: Dict[str, Any] = {
    "ip": [],
    "domain": {},
    "certificate": {},
    "cdn": {},
}
