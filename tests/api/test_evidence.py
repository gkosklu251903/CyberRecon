"""Ders 49's Evidence API. Mocks database/services/evidence_service.py the same way
tests/api/test_reports.py mocks dashboard/services/report_service.py."""


def test_list_evidence_requires_authentication(client):
    response = client.get("/evidence")
    assert response.status_code == 401


def test_list_evidence_returns_rows_for_a_viewer(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.evidence.evidence_service.list_evidence",
        lambda type_=None, severity=None, scan_id=None: [
            {"id": "ev-1", "scan_id": "scan-1", "target": "example.com", "type": "SECRET", "severity": "High"}
        ],
    )
    headers = login("viewer")
    response = client.get("/evidence", headers=headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["metadata"]["count"] == 1
    assert payload["data"][0]["type"] == "SECRET"


def test_list_evidence_forwards_query_filters(client, login, monkeypatch):
    captured = {}

    def fake_list_evidence(type_=None, severity=None, scan_id=None):
        captured.update(type_=type_, severity=severity, scan_id=scan_id)
        return []

    monkeypatch.setattr("dashboard.routers.evidence.evidence_service.list_evidence", fake_list_evidence)
    headers = login("viewer")
    response = client.get("/evidence?type=SECRET&severity=High&scan_id=scan-1", headers=headers)
    assert response.status_code == 200
    assert captured == {"type_": "SECRET", "severity": "High", "scan_id": "scan-1"}
