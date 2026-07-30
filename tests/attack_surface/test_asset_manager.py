import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.asset_manager import AssetManager
from models.attack_surface import API, DOMAIN, IP, PORT, SERVICE, SUBDOMAIN, TECHNOLOGY, WEB_APP


def _node(node_id, node_type, name, attributes=None):
    return {"id": node_id, "type": node_type, "name": name, "attributes": attributes or {}}


def _edge(source, relationship, target):
    return {"source": source, "relationship": relationship, "target": target}


def _sample_graph():
    return {
        "nodes": [
            _node("domain:example.com", "domain", "example.com"),
            _node("subdomain:api.example.com", "subdomain", "api.example.com"),
            _node("ip:1.2.3.4", "ip", "1.2.3.4"),
            _node("port:443", "port", "443", {"status": "OPEN"}),
            _node("service:HTTPS", "service", "HTTPS"),
            _node("technology:nginx", "technology", "nginx"),
            _node("api:REST API", "api", "REST API"),
            _node("finding:Missing CSP", "finding", "Missing CSP", {"severity": "Low"}),
        ],
        "edges": [
            _edge("domain:example.com", "resolves_to", "ip:1.2.3.4"),
            _edge("domain:example.com", "has_subdomain", "subdomain:api.example.com"),
            _edge("ip:1.2.3.4", "exposes", "port:443"),
            _edge("port:443", "runs", "service:HTTPS"),
            _edge("domain:example.com", "uses", "technology:nginx"),
            _edge("domain:example.com", "exposes", "api:REST API"),
            _edge("domain:example.com", "has_finding", "finding:Missing CSP"),
        ],
    }


def test_build_maps_graph_nodes_to_asset_types():
    assets, _ = AssetManager().build(_sample_graph())
    types_by_id = {asset.id: asset.type for asset in assets}

    assert types_by_id["domain:example.com"] == DOMAIN
    assert types_by_id["subdomain:api.example.com"] == SUBDOMAIN
    assert types_by_id["ip:1.2.3.4"] == IP
    assert types_by_id["port:443"] == PORT
    assert types_by_id["service:HTTPS"] == SERVICE
    assert types_by_id["technology:nginx"] == TECHNOLOGY
    assert types_by_id["api:REST API"] == API


def test_build_synthesizes_one_web_app_per_domain():
    assets, edges = AssetManager().build(_sample_graph())
    web_apps = [asset for asset in assets if asset.type == WEB_APP]

    assert len(web_apps) == 1
    assert web_apps[0].value == "example.com"
    assert any(edge.target == web_apps[0].id and edge.relationship == "HOSTS" for edge in edges)


def test_technologies_roll_up_to_the_owning_domain():
    assets, _ = AssetManager().build(_sample_graph())
    domain = next(asset for asset in assets if asset.type == DOMAIN)

    assert "nginx" in domain.technologies


def test_services_roll_up_to_the_ip():
    assets, _ = AssetManager().build(_sample_graph())
    ip_asset = next(asset for asset in assets if asset.type == IP)

    assert "443/HTTPS" in ip_asset.services


def test_findings_attach_to_their_asset():
    assets, _ = AssetManager().build(_sample_graph())
    domain = next(asset for asset in assets if asset.type == DOMAIN)

    assert "Missing CSP" in domain.findings
    assert domain.finding_severity_counts["Low"] == 1


def test_empty_graph_produces_no_assets():
    assets, edges = AssetManager().build({})
    assert assets == []
    assert edges == []
