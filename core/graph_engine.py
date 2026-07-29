from __future__ import annotations

from typing import List, Optional

import networkx as nx

from models.graph_node import GraphNode
from models.security_graph import SecurityGraph

DEFAULT_MAX_PATH_LENGTH = 8


class GraphEngine:
    """Basic NetworkX-backed operations over a SecurityGraph (Ders 26 item 4): search,
    neighbors, and path finding. No mutation - building the graph is RelationshipEngine's
    job, this only queries it."""

    def search_nodes(
        self,
        graph: SecurityGraph,
        node_type: Optional[str] = None,
        name_contains: Optional[str] = None,
    ) -> List[GraphNode]:
        nodes = graph.all_nodes()
        if node_type is not None:
            nodes = [node for node in nodes if node.type == node_type]
        if name_contains is not None:
            needle = name_contains.lower()
            nodes = [node for node in nodes if needle in node.name.lower()]
        return nodes

    def neighbors(self, graph: SecurityGraph, node_id: str) -> List[GraphNode]:
        if not graph.has_node(node_id):
            return []
        return [graph.get_node(neighbor_id) for neighbor_id in graph.graph.successors(node_id)]

    def find_paths(
        self, graph: SecurityGraph, source_id: str, target_id: str, max_length: int = DEFAULT_MAX_PATH_LENGTH
    ) -> List[List[GraphNode]]:
        if not graph.has_node(source_id) or not graph.has_node(target_id):
            return []
        try:
            raw_paths = nx.all_simple_paths(graph.graph, source_id, target_id, cutoff=max_length)
        except nx.NodeNotFound:
            return []
        return [[graph.get_node(node_id) for node_id in path] for path in raw_paths]

    def find_attack_paths(
        self, graph: SecurityGraph, from_type: str = "domain", to_type: str = "finding"
    ) -> List[List[GraphNode]]:
        """Lists every existing path from an entry-point node type to a finding node type
        (Ders 26 item 7). This is *not* automated exploitation - it only reports
        relationships already present in the graph, built from data the scan actually
        collected."""
        paths: List[List[GraphNode]] = []
        for source in graph.nodes_by_type(from_type):
            for target in graph.nodes_by_type(to_type):
                paths.extend(self.find_paths(graph, source.id, target.id))
        return paths
