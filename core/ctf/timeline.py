from __future__ import annotations

from typing import Any, Dict, List

from models.evidence import Evidence


class Timeline:
    """Ders 41 item 17's Evidence Timeline - the same evidence list evidence_chain.py
    links by asset, here just sorted chronologically for a "what happened, in what
    order" view a report reads well."""

    def build(self, evidence: List[Evidence]) -> List[Dict[str, Any]]:
        ordered = sorted(evidence, key=lambda item: item.timestamp)
        return [
            {
                "timestamp": item.timestamp,
                "id": item.id,
                "type": item.type,
                "description": item.description,
                "related_asset": item.related_asset,
            }
            for item in ordered
        ]
