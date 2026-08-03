"""Ders 47 item 10's Report API. Mocks dashboard/services/report_service.py."""


def test_list_reports_requires_authentication(client):
    response = client.get("/reports")
    assert response.status_code == 401


def test_list_reports_returns_completed_scans_for_a_viewer(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.reports.report_service.list_reports",
        lambda: [{"id": "abc123", "target": "example.com", "status": "completed"}],
    )
    headers = login("viewer")
    response = client.get("/reports", headers=headers)
    assert response.status_code == 200
    payload = response.json()
    assert payload["metadata"]["count"] == 1
    assert payload["data"][0]["id"] == "abc123"


def test_get_report_404_for_unknown_id(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.reports.report_service.get_report", lambda report_id: None)
    headers = login("viewer")
    response = client.get("/reports/does-not-exist", headers=headers)
    assert response.status_code == 404


def test_download_report_404_when_file_missing(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.reports.report_service.report_file_path", lambda report_id, fmt: None
    )
    headers = login("viewer")
    response = client.get("/reports/abc123/download", headers=headers)
    assert response.status_code == 404


def test_download_report_streams_the_file(client, login, monkeypatch, tmp_path):
    report_file = tmp_path / "report.json"
    report_file.write_text('{"ok": true}', encoding="utf-8")
    monkeypatch.setattr(
        "dashboard.routers.reports.report_service.report_file_path", lambda report_id, fmt: report_file
    )
    headers = login("viewer")
    response = client.get("/reports/abc123/download?fmt=json", headers=headers)
    assert response.status_code == 200
    assert response.json() == {"ok": True}
