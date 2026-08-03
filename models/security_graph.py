from __future__ import annotations

from typing import Any, Dict, List, Optional

import networkx as nx

from models.graph_edge import GraphEdge
from models.graph_node import GraphNode


class SecurityGraph:
    """Thin wrapper around a networkx.DiGraph - holds the data, no analysis logic (that
    lives in core/graph_engine.py, core/relationship_engine.py, core/attack_surface_graph.py)."""

    def __init__(self, graph: Optional[nx.DiGraph] = None) -> None:
        self.graph: nx.DiGraph = graph if graph is not None else nx.DiGraph()

    def add_node(self, node: GraphNode) -> None:
        self.graph.add_node(node.id, type=node.type, name=node.name, attributes=dict(node.attributes))

    def add_edge(self, edge: GraphEdge) -> None:
        self.graph.add_edge(
            edge.source, edge.target, relationship=edge.relationship, attributes=dict(edge.attributes)
        )

    def has_node(self, node_id: str) -> bool:
        return self.graph.has_node(node_id)

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        if node_id not in self.graph.nodes:
            return None
        data = self.graph.nodes[node_id]
        return GraphNode(
            id=node_id, type=data["type"], name=data["name"], attributes=data.get("attributes", {})
        )

    def nodes_by_type(self, node_type: str) -> List[GraphNode]:
        return [
            self.get_node(node_id)
            for node_id, data in self.graph.nodes(data=True)
            if data.get("type") == node_type
        ]

    def all_nodes(self) -> List[GraphNode]:
        return [self.get_node(node_id) for node_id in self.graph.nodes]

    def all_edges(self) -> List[GraphEdge]:
        return [
            GraphEdge(
                source=source,
                target=target,
                relationship=data.get("relationship", ""),
                attributes=data.get("attributes", {}),
            )
            for source, target, data in self.graph.edges(data=True)
        ]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nodes": [node.to_dict() for node in self.all_nodes()],
            "edges": [edge.to_dict() for edge in self.all_edges()],
        }
