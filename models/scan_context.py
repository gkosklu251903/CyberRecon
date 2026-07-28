from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class ScanContext:
    """Shared, mutable state passed through the analyzer pipeline for a single target.

    Built once per scan (one HTTP fetch + HTML parse) so every analyzer step reads the
    same response/soup instead of re-fetching, and writes its own output into `reports`
    under a stable step name instead of being threaded through by hand.
    """

    target: str
    http: Any
    parser: Any
    raw_headers: Dict[str, str]
    elapsed: float
    reports: Dict[str, Any] = field(default_factory=dict)
    metrics: Dict[str, float] = field(default_factory=dict)
    timeline: List[Dict[str, Any]] = field(default_factory=list)
    errors: Dict[str, str] = field(default_factory=dict)

    @property
    def soup(self) -> Any:
        return self.parser.soup
