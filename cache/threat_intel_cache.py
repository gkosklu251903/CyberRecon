from __future__ import annotations

from datetime import timedelta
from typing import Any, Callable, Dict, Optional

from models.threat_intel import DEFAULT_TTL_HOURS, ThreatIntelResult, utc_now


class ThreatIntelCache:
    """Keeps a scan from re-querying the same indicator's threat intelligence twice
    within its TTL (Ders 27 item 12). Preserves `first_seen` across a refresh so repeated
    lookups of the same indicator show real history, not just the latest snapshot."""

    def __init__(self, ttl_hours: float = DEFAULT_TTL_HOURS, now_fn: Callable[[], Any] = utc_now) -> None:
        self.ttl_hours = ttl_hours
        self._now = now_fn
        self._entries: Dict[str, ThreatIntelResult] = {}

    def get(self, key: str) -> Optional[ThreatIntelResult]:
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expires_at is not None and self._now() >= entry.expires_at:
            del self._entries[key]
            return None
        entry.last_seen = self._now()
        return entry

    def set(
        self,
        key: str,
        value: Dict[str, Any],
        confidence: float,
        source: str,
        ttl_hours: Optional[float] = None,
    ) -> ThreatIntelResult:
        now = self._now()
        existing = self._entries.get(key)
        first_seen = existing.first_seen if existing is not None else now
        effective_ttl = self.ttl_hours if ttl_hours is None else ttl_hours

        result = ThreatIntelResult(
            value=value,
            confidence=confidence,
            source=source,
            collected_at=now,
            expires_at=now + timedelta(hours=effective_ttl),
            first_seen=first_seen,
            last_seen=now,
        )
        self._entries[key] = result
        return result

    def clear(self) -> None:
        self._entries.clear()

    def size(self) -> int:
        return len(self._entries)
