from __future__ import annotations

from typing import Any, Dict, List

from models.evidence import EVIDENCE_TYPE_RANK, Evidence, EvidenceLink


class EvidenceChain:
    """Ders 41 item 3/4/29 - links evidence into a "how did we get here" chain: within
    each related asset, evidence is ordered by `EVIDENCE_TYPE_RANK` (item 3's
    Recon -> Port -> Service -> ... -> Flag progression), and each item links to the next
    one found on the same asset. Never asserted by a detector itself - this only reads
    the type/asset each Evidence item already carries and infers a plausible order."""

    def build(self, evidence: List[Evidence]) -> List[EvidenceLink]:
        links: List[EvidenceLink] = []
        for asset, items in self._grouped_by_asset(evidence).items():
            ordered = sorted(items, key=lambda item: (EVIDENCE_TYPE_RANK.get(item.type, 99), item.timestamp))
            for earlier, later in zip(ordered, ordered[1:]):
                links.append(EvidenceLink(source=earlier.id, target=later.id))
        return links

    def graph(self, evidence: List[Evidence]) -> Dict[str, Any]:
        """Item 4's Evidence Graph - a dashboard-renderable node/edge shape, the same
        convention core/correlation/correlation_graph.py and core/attack_surface_graph.py
        already use."""
        links = self.build(evidence)
        return {
            "nodes": [
                {"id": item.id, "type": item.type, "label": item.description, "asset": item.related_asset}
                for item in evidence
            ],
            "edges": [link.to_dict() for link in links],
        }

    def _grouped_by_asset(self, evidence: List[Evidence]) -> Dict[str, List[Evidence]]:
        groups: Dict[str, List[Evidence]] = {}
        for item in evidence:
            groups.setdefault(item.related_asset or "unknown", []).append(item)
        return groups
