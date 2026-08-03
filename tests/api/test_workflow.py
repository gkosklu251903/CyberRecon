"""Ders 47 item 9's Workflow API. Mocks dashboard/services/workflow_service.py - Ders
44's core/workflow/workflow_manager.WorkflowManager already has its own full test suite
(tests/workflow/); these tests only cover this ders' new HTTP layer: routing, auth
gating, and error mapping."""

from core.workflow.workflow_manager import WorkflowValidationError
from core.workflow.workflow_validator import ValidationIssue


def test_workflow_run_requires_authentication(client):
    response = client.post("/workflow/run", json={"target": "example.com"})
    assert response.status_code == 401


def test_workflow_run_requires_at_least_analyst(client, login):
    headers = login("viewer")
    response = client.post("/workflow/run", json={"target": "example.com"}, headers=headers)
    assert response.status_code == 403


def test_workflow_run_starts_successfully_for_an_analyst(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.workflow.workflow_service.start_run",
        lambda target, configuration: {"target": target, "status": "started"},
    )
    headers = login("analyst")
    response = client.post("/workflow/run", json={"target": "example.com"}, headers=headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "success"
    assert payload["data"]["status"] == "started"


def test_workflow_run_maps_validation_errors_to_422(client, login, monkeypatch):
    def _raise(target, configuration):
        raise WorkflowValidationError([ValidationIssue(check="dependencies", message="Missing PyYAML.")])

    monkeypatch.setattr("dashboard.routers.workflow.workflow_service.start_run", _raise)
    headers = login("admin")
    response = client.post("/workflow/run", json={"target": "example.com"}, headers=headers)
    assert response.status_code == 422


def test_workflow_status_requires_authentication(client):
    response = client.get("/workflow/status", params={"target": "example.com"})
    assert response.status_code == 401


def test_workflow_status_404_when_no_checkpoint_exists(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.workflow.workflow_service.get_status", lambda target: None)
    headers = login("viewer")
    response = client.get("/workflow/status", params={"target": "example.com"}, headers=headers)
    assert response.status_code == 404


def test_workflow_status_returns_state_for_a_viewer(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.workflow.workflow_service.get_status",
        lambda target: {"workflow_id": "WF-1", "status": "COMPLETED"},
    )
    headers = login("viewer")
    response = client.get("/workflow/status", params={"target": "example.com"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["data"]["status"] == "COMPLETED"


def test_workflow_cancel_returns_404_when_nothing_to_cancel(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.workflow.workflow_service.cancel", lambda target: False)
    headers = login("analyst")
    response = client.post("/workflow/cancel", json={"target": "example.com"}, headers=headers)
    assert response.status_code == 404


def test_workflow_resume_returns_404_when_not_found(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.workflow.workflow_service.start_resume",
        lambda target: {"target": target, "status": "not_found"},
    )
    headers = login("analyst")
    response = client.post("/workflow/resume", json={"target": "example.com"}, headers=headers)
    assert response.status_code == 404
