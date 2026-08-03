"""Ders 47 item 12's Cluster API. Mocks dashboard/services/cluster_service.py - Ders
46's core/distributed/coordinator.Coordinator already has its own full test suite
(tests/distributed/); these tests only cover this ders' new HTTP layer."""


def test_cluster_status_requires_authentication(client):
    response = client.get("/cluster/status")
    assert response.status_code == 401


def test_cluster_status_returns_state_for_a_viewer(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.cluster.cluster_service.cluster_status",
        lambda: {"workers": 2, "online": 2, "tasks": 0},
    )
    headers = login("viewer")
    response = client.get("/cluster/status", headers=headers)
    assert response.status_code == 200
    assert response.json()["data"]["workers"] == 2


def test_cluster_workers_lists_registered_nodes(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.cluster.cluster_service.list_workers",
        lambda: [{"node_id": "worker-1", "status": "ONLINE"}],
    )
    headers = login("viewer")
    response = client.get("/cluster/workers", headers=headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["metadata"]["count"] == 1
    assert payload["data"][0]["node_id"] == "worker-1"


def test_restart_worker_requires_admin_not_just_analyst(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.cluster.cluster_service.restart_worker", lambda node_id: True)
    headers = login("analyst")
    response = client.post("/cluster/restart-worker", json={"node_id": "worker-1"}, headers=headers)
    assert response.status_code == 403


def test_restart_worker_succeeds_for_admin(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.cluster.cluster_service.restart_worker", lambda node_id: True)
    headers = login("admin")
    response = client.post("/cluster/restart-worker", json={"node_id": "worker-1"}, headers=headers)
    assert response.status_code == 200


def test_restart_worker_404_for_an_unknown_node(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.cluster.cluster_service.restart_worker", lambda node_id: False)
    headers = login("admin")
    response = client.post("/cluster/restart-worker", json={"node_id": "ghost"}, headers=headers)
    assert response.status_code == 404
