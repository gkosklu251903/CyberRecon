import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest
from fastapi.testclient import TestClient

from dashboard import store


@pytest.fixture(autouse=True)
def isolated_store(tmp_path, monkeypatch):
    """Every test gets its own SQLite DB/report dir under tmp_path - dashboard/store.py
    reads its paths from module-level constants, so redirecting those keeps tests from
    ever touching the real repo's output/ directory."""
    monkeypatch.setattr(store, "DB_PATH", tmp_path / "dashboard.db")
    monkeypatch.setattr(store, "OUTPUT_DIR", tmp_path)
    monkeypatch.setattr(store, "REPORTS_DIR", tmp_path / "dashboard_reports")
    store.init_db()


@pytest.fixture
def client():
    from dashboard.app import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def login(client):
    """Returns a function that logs a seed user in (config/api.yaml's real
    admin/analyst/viewer accounts, all password "changeme") and hands back an
    Authorization header dict ready to merge into a request's `headers=`."""

    def _login(username: str, password: str = "changeme") -> dict:
        response = client.post("/auth/login", json={"username": username, "password": password})
        assert response.status_code == 200, response.text
        token = response.json()["data"]["access_token"]
        return {"Authorization": f"Bearer {token}"}

    return _login
