"""Ders 47 item 6/7/8's Scan API. Mocks dashboard/services/scan_service.py so these
tests exercise only the router's HTTP contract (status codes, validation, error shape) -
never a real network scan."""


def test_create_scan_requires_a_non_empty_target(client):
    response = client.post("/api/scan", json={"target": "   "})
    assert response.status_code == 400


def test_create_scan_returns_202_with_a_queued_id(client, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.scan.scan_service.create_scan",
        lambda target, profile, ports, port_range: {"id": "abc123", "status": "queued"},
    )
    response = client.post("/api/scan", json={"target": "example.com"})
    assert response.status_code == 202
    assert response.json() == {"id": "abc123", "status": "queued"}


def test_get_scan_returns_404_for_an_unknown_id(client, monkeypatch):
    monkeypatch.setattr("dashboard.routers.scan.scan_service.get_scan", lambda scan_id: None)
    response = client.get("/api/scan/does-not-exist")
    assert response.status_code == 404


def test_get_scan_returns_the_scan_payload(client, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.scan.scan_service.get_scan",
        lambda scan_id: {"id": scan_id, "status": "completed", "target": "example.com"},
    )
    response = client.get("/api/scan/abc123")
    assert response.status_code == 200
    assert response.json()["target"] == "example.com"


def test_list_scans_forwards_the_query_param(client, monkeypatch):
    captured = {}

    def _fake_list(query=None):
        captured["query"] = query
        return []

    monkeypatch.setattr("dashboard.routers.scan.scan_service.list_scans", _fake_list)
    response = client.get("/api/scans?q=example")
    assert response.status_code == 200
    assert captured["query"] == "example"


def test_delete_scan_returns_404_for_an_unknown_id(client, monkeypatch):
    monkeypatch.setattr("dashboard.routers.scan.scan_service.delete_scan", lambda scan_id: None)
    response = client.delete("/api/scan/does-not-exist")
    assert response.status_code == 404


def test_scan_endpoints_do_not_require_authentication(client, monkeypatch):
    """Preserves the pre-existing (unauthenticated) UI-facing behavior - see the
    module docstring on dashboard/routers/scan.py for why."""
    monkeypatch.setattr("dashboard.routers.scan.scan_service.list_scans", lambda query=None: [])
    response = client.get("/api/scans")
    assert response.status_code == 200
