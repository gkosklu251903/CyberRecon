def test_health_returns_ok_status_and_version(client):
    """Ders 47 item 5."""
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert "version" in payload


def test_health_requires_no_authentication(client):
    response = client.get("/health")
    assert response.status_code == 200
