from __future__ import annotations

from typing import Any, Dict, List

import networkx as nx

from models.security_graph import SecurityGraph

# Node types that represent something reachable/probeable - the security-focused view of
# the Knowledge Graph (Ders 26 item 5). OWASP/MITRE/Recommendation nodes are the *result*
# of analysis, not part of the surface itself, so they're excluded here.
ATTACK_SURFACE_TYPES = {
    "domain",
    "subdomain",
    "ip",
    "port",
    "service",
    "technology",
    "cms",
    "framework",
    "api",
    "endpoint",
    "authentication",
    "finding",
}

# Node types directly exposed to the outside - contribute a small exposure bonus to risk.
EXPOSED_TYPES = {"port", "api", "endpoint"}

SEVERITY_SCORE = {"Critical": 100, "High": 75, "Medium": 50, "Low": 25, "Info": 10}
EXPOSURE_BONUS = 15


class AttackSurfaceGraph:
    """Extracts the attack-surface-only view of a SecurityGraph and scores each node by
    how much downstream risk it leads to (Ders 26 items 5 and 8)."""

    def extract(self, graph: SecurityGraph) -> SecurityGraph:
        subgraph = SecurityGraph()
        for node in graph.all_nodes():
            if node.type in ATTACK_SURFACE_TYPES:
                subgraph.add_node(node)
        for edge in graph.all_edges():
            if subgraph.has_node(edge.source) and subgraph.has_node(edge.target):
                subgraph.add_edge(edge)
        return subgraph

    def score_node(self, graph: SecurityGraph, node_id: str) -> int:
        if not graph.has_node(node_id):
            return 0

        descendant_ids = nx.descendants(graph.graph, node_id)
        findings = [
            graph.get_node(descendant_id)
            for descendant_id in descendant_ids
            if graph.graph.nodes[descendant_id].get("type") == "finding"
        ]
        if not findings:
            return 0

        severities = [finding.attributes.get("severity", "Medium") for finding in findings]
        base = sum(SEVERITY_SCORE.get(severity, SEVERITY_SCORE["Medium"]) for severity in severities) / len(
            severities
        )

        node = graph.get_node(node_id)
        exposure_bonus = EXPOSURE_BONUS if node.type in EXPOSED_TYPES else 0

        return min(100, round(base + exposure_bonus))

    def top_risk_nodes(self, graph: SecurityGraph, limit: int = 10) -> List[Dict[str, Any]]:
        scored = [(node, self.score_node(graph, node.id)) for node in graph.all_nodes()]
        scored = [(node, score) for node, score in scored if score > 0]
        scored.sort(key=lambda pair: pair[1], reverse=True)
        return [
            {"id": node.id, "type": node.type, "name": node.name, "score": score}
            for node, score in scored[:limit]
        ]
