import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.surface_engine import AttackSurfaceEngine
from core.attack_surface.surface_trend import SurfaceTrend


def _node(node_id, node_type, name, attributes=None):
    return {"id": node_id, "type": node_type, "name": name, "attributes": attributes or {}}


def _edge(source, relationship, target):
    return {"source": source, "relationship": relationship, "target": target}


def _sample_graph():
    return {
        "nodes": [
            _node("domain:example.com", "domain", "example.com"),
            _node("subdomain:admin.example.com", "subdomain", "admin.example.com"),
            _node("subdomain:dev.example.com", "subdomain", "dev.example.com"),
            _node("ip:1.2.3.4", "ip", "1.2.3.4"),
            _node("port:443", "port", "443"),
            _node("service:HTTPS", "service", "HTTPS"),
            _node("finding:Missing CSP", "finding", "Missing CSP", {"severity": "High"}),
        ],
        "edges": [
            _edge("domain:example.com", "resolves_to", "ip:1.2.3.4"),
            _edge("domain:example.com", "has_subdomain", "subdomain:admin.example.com"),
            _edge("domain:example.com", "has_subdomain", "subdomain:dev.example.com"),
            _edge("ip:1.2.3.4", "exposes", "port:443"),
            _edge("port:443", "runs", "service:HTTPS"),
            _edge("domain:example.com", "has_finding", "finding:Missing CSP"),
        ],
    }


def test_build_returns_full_attack_surface_summary():
    engine = AttackSurfaceEngine()
    surface = engine.build("example.com", _sample_graph())

    assert surface.summary["domains"] == 1
    assert surface.summary["subdomains"] == 2
    assert surface.summary["web_apps"] == 1
    assert "example.com" in surface.known_assets
    assert "dev.example.com" in surface.shadow_assets
    assert surface.top_risky_assets


def test_to_dict_matches_json_shape():
    engine = AttackSurfaceEngine()
    surface = engine.build("example.com", _sample_graph())

    payload = surface.to_dict()

    assert payload["target"] == "example.com"
    assert "total_assets" in payload["attack_surface"]
    assert set(payload["exposure"].keys()) >= {"high", "medium", "low"}


def test_aggregate_multi_target_sums_asset_counts():
    engine = AttackSurfaceEngine()
    surface_a = engine.build("a.com", _sample_graph())
    surface_b = engine.build("b.com", {"nodes": [], "edges": []})

    aggregate = engine.aggregate_multi_target([surface_a, surface_b])

    assert aggregate["overall"]["targets_scanned"] == 2
    assert aggregate["overall"]["total_assets"] == len(surface_a.assets) + len(surface_b.assets)


def test_record_trend_persists_a_snapshot(tmp_path):
    trend = SurfaceTrend(history_dir=tmp_path)
    engine = AttackSurfaceEngine(trend=trend)

    surface = engine.build("example.com", _sample_graph(), record_trend=True)

    assert trend.get_snapshots("example.com")
    assert trend.get_snapshots("example.com")[0]["asset_count"] == len(surface.assets)
