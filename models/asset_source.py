from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass(frozen=True)
class AssetSource:
    """One origin an asset was observed from (Ders 28 item 5) - kept even after
    deduplication merges repeated sightings into a single Asset, so the report can show
    *why* something is trusted (e.g. seen in both DNS and Certificate Transparency)."""

    name: str

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name}
