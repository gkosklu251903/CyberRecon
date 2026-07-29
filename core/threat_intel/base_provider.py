from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict


class ThreatIntelProvider(ABC):
    """Common interface every passive intelligence source implements (Ders 27 items 10/11).
    A provider takes one indicator (an IP, a domain, ...) and returns a plain dict of
    facts it could establish - never raises for a lookup failure, since one unreachable
    source must not break the rest of the scan (same isolation principle as
    core/analyzer_manager.py's per-step error handling)."""

    name: str = "unknown"

    @abstractmethod
    def lookup(self, indicator: str) -> Dict[str, Any]:
        """Return whatever facts could be established about `indicator`. On failure,
        return an empty/near-empty dict with confidence 0.0 rather than raising."""
        raise NotImplementedError
