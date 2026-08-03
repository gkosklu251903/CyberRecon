def test_login_with_valid_credentials_returns_a_bearer_token(client):
    """Ders 47 item 4."""
    response = client.post("/auth/login", json={"username": "admin", "password": "changeme"})
    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "success"
    assert payload["data"]["token_type"] == "bearer"
    assert payload["data"]["role"] == "ADMIN"
    assert payload["data"]["access_token"]


def test_login_with_wrong_password_is_rejected(client):
    response = client.post("/auth/login", json={"username": "admin", "password": "wrong"})
    assert response.status_code == 401
    payload = response.json()
    assert payload["error"] == "HTTPException"
    assert "request_id" in payload


def test_login_with_unknown_username_is_rejected(client):
    response = client.post("/auth/login", json={"username": "ghost", "password": "changeme"})
    assert response.status_code == 401


def test_me_requires_a_token(client):
    response = client.get("/auth/me")
    assert response.status_code == 401


def test_me_returns_the_authenticated_users_identity(client, login):
    headers = login("analyst")
    response = client.get("/auth/me", headers=headers)
    assert response.status_code == 200
    data = response.json()["data"]
    assert data["username"] == "analyst"
    assert data["role"] == "ANALYST"


def test_a_malformed_bearer_token_is_rejected(client):
    response = client.get("/auth/me", headers={"Authorization": "Bearer not-a-real-token"})
    assert response.status_code == 401


def test_every_seed_role_can_log_in(client, login):
    for username, role in (("admin", "ADMIN"), ("analyst", "ANALYST"), ("viewer", "VIEWER")):
        headers = login(username)
        response = client.get("/auth/me", headers=headers)
        assert response.json()["data"]["role"] == role
