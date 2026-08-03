import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.relationship_engine import RelationshipEngine
from models.scan_context import ScanContext


def _build_context() -> ScanContext:
    reports = {
        "network": {"ip_addresses": ["93.184.216.34"]},
        "ports": {"ports": [{"port": 443, "status": "OPEN", "service_info": {"service": "HTTPS"}}]},
        "technology": {"technologies": [{"name": "nginx", "category": "Server"}]},
        "tech_fingerprint": {"cms": {"detected": "WordPress", "version": "6.0"}, "frameworks": {}},
        "api_discovery": {"discovery": {"endpoints": [{"path": "/api/users", "url": "https://x/api/users"}]}},
        "auth_session": {"discovery": {"login_found": True}},
    }
    return ScanContext(
        target="https://example.com", http=None, parser=None, raw_headers={}, elapsed=0.1, reports=reports
    )


def _decision_engine_report():
    return {
        "priority_findings": [
            {
                "title": "CMS-001",
                "severity": "High",
                "category": "CMS",
                "owasp_top10": ["A07:2021-Identification and Authentication Failures"],
                "mitre_techniques": ["T1110"],
            },
            {
                "title": "Content-Security-Policy",
                "severity": "High",
                "category": "Header",
                "owasp_top10": ["A05:2021-Security Misconfiguration"],
                "mitre_techniques": [],
            },
        ],
        "recommendations": [
            {"title": "Harden WordPress login", "category": "CMS", "owasp": ["A07"], "mitre": ["T1110"]},
        ],
    }


def test_build_creates_domain_ip_port_service_chain():
    graph = RelationshipEngine().build("https://example.com", _build_context(), _decision_engine_report())

    types = {node.type for node in graph.all_nodes()}
    assert {
        "domain",
        "ip",
        "port",
        "service",
        "technology",
        "cms",
        "api",
        "endpoint",
        "authentication",
    } <= types

    domain_node = graph.nodes_by_type("domain")[0]
    ip_node = graph.nodes_by_type("ip")[0]
    port_node = graph.nodes_by_type("port")[0]
    assert any(edge.source == domain_node.id and edge.target == ip_node.id for edge in graph.all_edges())
    assert any(edge.source == ip_node.id and edge.target == port_node.id for edge in graph.all_edges())


def test_build_attaches_findings_to_the_right_parent():
    graph = RelationshipEngine().build("https://example.com", _build_context(), _decision_engine_report())

    cms_node = graph.nodes_by_type("cms")[0]
    cms_finding = next(node for node in graph.nodes_by_type("finding") if node.name == "CMS-001")
    assert any(
        edge.source == cms_node.id and edge.target == cms_finding.id and edge.relationship == "has_finding"
        for edge in graph.all_edges()
    )

    domain_node = graph.nodes_by_type("domain")[0]
    header_finding = next(
        node for node in graph.nodes_by_type("finding") if node.name == "Content-Security-Policy"
    )
    assert any(
        edge.source == domain_node.id
        and edge.target == header_finding.id
        and edge.relationship == "has_finding"
        for edge in graph.all_edges()
    )


def test_build_resolves_owasp_and_mitre_nodes_with_real_names():
    graph = RelationshipEngine().build("https://example.com", _build_context(), _decision_engine_report())

    owasp_nodes = graph.nodes_by_type("owasp_category")
    mitre_nodes = graph.nodes_by_type("mitre_technique")

    assert any(node.id == "owasp_category:A07" for node in owasp_nodes)
    assert any(node.id == "owasp_category:A05" for node in owasp_nodes)
    assert any(node.id == "mitre_technique:T1110" and "Brute Force" in node.name for node in mitre_nodes)


def test_build_attaches_recommendation_to_parent_and_mappings():
    graph = RelationshipEngine().build("https://example.com", _build_context(), _decision_engine_report())

    recommendation_node = graph.nodes_by_type("recommendation")[0]
    cms_node = graph.nodes_by_type("cms")[0]

    assert any(
        edge.source == cms_node.id
        and edge.target == recommendation_node.id
        and edge.relationship == "recommends_for"
        for edge in graph.all_edges()
    )
    assert any(
        edge.source == recommendation_node.id and edge.relationship == "maps_to"
        for edge in graph.all_edges()
        if edge.target.startswith("owasp_category:") or edge.target.startswith("mitre_technique:")
    )


def test_build_with_no_ports_or_cms_still_produces_domain_only_graph():
    context = ScanContext(
        target="https://empty.example",
        http=None,
        parser=None,
        raw_headers={},
        elapsed=0.1,
        reports={"network": {"ip_addresses": []}},
    )

    graph = RelationshipEngine().build(
        "https://empty.example", context, {"priority_findings": [], "recommendations": []}
    )

    assert len(graph.all_nodes()) == 1
    assert graph.all_nodes()[0].type == "domain"
    assert graph.all_edges() == []
