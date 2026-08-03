import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.attack_surface_graph import AttackSurfaceGraph
from core.graph_engine import GraphEngine
from models.graph_edge import GraphEdge
from models.graph_node import GraphNode
from models.security_graph import SecurityGraph


def _build_chain_graph() -> SecurityGraph:
    """domain -> ip -> port -> finding, plus a finding -> owasp_category edge."""
    graph = SecurityGraph()
    graph.add_node(GraphNode(id="domain:example.com", type="domain", name="example.com"))
    graph.add_node(GraphNode(id="ip:1.2.3.4", type="ip", name="1.2.3.4"))
    graph.add_node(GraphNode(id="port:443", type="port", name="443"))
    graph.add_node(
        GraphNode(
            id="finding:Missing HSTS", type="finding", name="Missing HSTS", attributes={"severity": "High"}
        )
    )
    graph.add_node(
        GraphNode(id="owasp_category:A05", type="owasp_category", name="A05: Security Misconfiguration")
    )

    graph.add_edge(GraphEdge(source="domain:example.com", relationship="resolves_to", target="ip:1.2.3.4"))
    graph.add_edge(GraphEdge(source="ip:1.2.3.4", relationship="exposes", target="port:443"))
    graph.add_edge(GraphEdge(source="port:443", relationship="has_finding", target="finding:Missing HSTS"))
    graph.add_edge(
        GraphEdge(source="finding:Missing HSTS", relationship="maps_to", target="owasp_category:A05")
    )
    return graph


def test_search_nodes_by_type_and_name():
    graph = _build_chain_graph()
    engine = GraphEngine()

    ports = engine.search_nodes(graph, node_type="port")
    assert [node.id for node in ports] == ["port:443"]

    matches = engine.search_nodes(graph, name_contains="hsts")
    assert [node.id for node in matches] == ["finding:Missing HSTS"]


def test_neighbors_returns_direct_successors():
    graph = _build_chain_graph()
    engine = GraphEngine()

    neighbors = engine.neighbors(graph, "ip:1.2.3.4")
    assert [node.id for node in neighbors] == ["port:443"]

    assert engine.neighbors(graph, "node:does-not-exist") == []


def test_find_paths_between_two_nodes():
    graph = _build_chain_graph()
    engine = GraphEngine()

    paths = engine.find_paths(graph, "domain:example.com", "finding:Missing HSTS")

    assert len(paths) == 1
    assert [node.id for node in paths[0]] == [
        "domain:example.com",
        "ip:1.2.3.4",
        "port:443",
        "finding:Missing HSTS",
    ]


def test_find_paths_missing_node_returns_empty():
    graph = _build_chain_graph()
    engine = GraphEngine()

    assert engine.find_paths(graph, "domain:example.com", "node:missing") == []


def test_find_attack_paths_domain_to_finding():
    graph = _build_chain_graph()
    engine = GraphEngine()

    paths = engine.find_attack_paths(graph, from_type="domain", to_type="finding")

    assert len(paths) == 1
    assert paths[0][0].type == "domain"
    assert paths[0][-1].type == "finding"


def test_attack_surface_extract_excludes_owasp_nodes():
    graph = _build_chain_graph()
    surface = AttackSurfaceGraph().extract(graph)

    types = {node.type for node in surface.all_nodes()}
    assert "owasp_category" not in types
    assert {"domain", "ip", "port", "finding"} <= types


def test_attack_surface_score_node_reflects_downstream_findings():
    graph = _build_chain_graph()
    attack_surface_graph = AttackSurfaceGraph()

    port_score = attack_surface_graph.score_node(graph, "port:443")
    assert port_score > 0  # High severity finding downstream + port exposure bonus

    isolated_score = attack_surface_graph.score_node(graph, "owasp_category:A05")
    assert isolated_score == 0  # no downstream findings from a leaf node


def test_attack_surface_top_risk_nodes_sorted_descending():
    graph = _build_chain_graph()
    top_nodes = AttackSurfaceGraph().top_risk_nodes(graph)

    scores = [entry["score"] for entry in top_nodes]
    assert scores == sorted(scores, reverse=True)
