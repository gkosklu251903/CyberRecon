from __future__ import annotations

from typing import Any, Dict, List

from models.correlation_result import CorrelationResult
from models.finding_lifecycle import FindingLifecycle

# Node types this graph understands - deliberately its own small vocabulary rather than
# reusing models/graph_node.NODE_TYPES: Ders 26's Knowledge Graph models the whole attack
# surface (ports, services, certificates, ...), while this graph exists purely to visualize
# asset -> finding -> correlation relationships (Ders 33 item 4) for a dashboard widget.
NODE_ASSET = "asset"
NODE_FINDING = "finding"
NODE_CORRELATION = "correlation"


class CorrelationGraphBuilder:
    """Builds the small asset/finding/correlation graph a dashboard widget can render
    (Ders 33 items 4/14) out of AssetFindingCorrelationEngine's results, and a scan-by-scan
    timeline (item 15) out of Ders 32's FindingLifecycle records - no new data collection,
    everything here traces back to a CorrelationResult or FindingLifecycle already built
    elsewhere."""

    def build(self, results: List[CorrelationResult]) -> Dict[str, Any]:
        nodes: List[Dict[str, Any]] = []
        edges: List[Dict[str, Any]] = []
        seen_node_ids = set()

        def add_node(node_id: str, node_type: str, name: str, attributes: Dict[str, Any]) -> None:
            if node_id in seen_node_ids:
                return
            seen_node_ids.add(node_id)
            nodes.append({"id": node_id, "type": node_type, "name": name, "attributes": attributes})

        for result in results:
            asset_id = f"{NODE_ASSET}:{result.asset}"
            add_node(
                asset_id,
                NODE_ASSET,
                result.asset,
                {"priority": result.priority, "correlation_score": result.correlation_score},
            )

            for finding in result.findings:
                title = finding.get("title")
                if not title:
                    continue
                finding_id = f"{NODE_FINDING}:{title}"
                add_node(
                    finding_id,
                    NODE_FINDING,
                    title,
                    {"category": finding.get("category"), "severity": finding.get("severity")},
                )
                edges.append({"source": asset_id, "relationship": "has_finding", "target": finding_id})

            for correlation in result.correlations:
                correlation_id = f"{NODE_CORRELATION}:{result.asset}:{correlation.type}"
                add_node(
                    correlation_id,
                    NODE_CORRELATION,
                    correlation.type,
                    {
                        "confidence": correlation.confidence,
                        "weight": correlation.weight,
                        "label": correlation.label,
                    },
                )
                edges.append({"source": asset_id, "relationship": "correlated_by", "target": correlation_id})
                for title in correlation.finding_titles:
                    finding_id = f"{NODE_FINDING}:{title}"
                    if finding_id in seen_node_ids:
                        edges.append(
                            {
                                "source": finding_id,
                                "relationship": "participates_in",
                                "target": correlation_id,
                            }
                        )

        return {"nodes": nodes, "edges": edges}

    def timeline(self, lifecycles: List[FindingLifecycle]) -> List[Dict[str, Any]]:
        """One row per tracked finding, its scan-by-scan appearance (item 15's diagram) -
        directly off FindingLifecycle.scan_ids, nothing recomputed."""
        return [
            {
                "title": lifecycle.title,
                "category": lifecycle.category,
                "status": lifecycle.status,
                "first_seen": lifecycle.first_seen,
                "last_seen": lifecycle.last_seen,
                "scan_ids": list(lifecycle.scan_ids),
            }
            for lifecycle in lifecycles
        ]
