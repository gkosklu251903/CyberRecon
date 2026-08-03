"""Ders 47 item 11's Plugin API. Mocks dashboard/services/plugin_service.py - the
underlying plugins.manager.PluginManager already has its own full test suite."""


def test_list_plugins_requires_authentication(client):
    response = client.get("/plugins")
    assert response.status_code == 401


def test_list_plugins_returns_the_plugin_list_for_a_viewer(client, login, monkeypatch):
    monkeypatch.setattr(
        "dashboard.routers.plugins.plugin_service.list_plugins",
        lambda: [{"name": "dns", "version": "1.0.0", "enabled": True}],
    )
    headers = login("viewer")
    response = client.get("/plugins", headers=headers)
    assert response.status_code == 200
    assert response.json()["data"][0]["name"] == "dns"


def test_get_plugin_404_for_unknown_name(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.plugins.plugin_service.get_plugin", lambda name: None)
    headers = login("viewer")
    response = client.get("/plugins/ghost", headers=headers)
    assert response.status_code == 404


def test_enable_plugin_requires_at_least_analyst(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.plugins.plugin_service.enable_plugin", lambda name: True)
    headers = login("viewer")
    response = client.post("/plugins/enable", params={"name": "dns"}, headers=headers)
    assert response.status_code == 403


def test_enable_plugin_succeeds_for_analyst(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.plugins.plugin_service.enable_plugin", lambda name: True)
    headers = login("analyst")
    response = client.post("/plugins/enable", params={"name": "dns"}, headers=headers)
    assert response.status_code == 200
    assert response.json()["data"]["enabled"] is True


def test_disable_plugin_404_for_unknown_name(client, login, monkeypatch):
    monkeypatch.setattr("dashboard.routers.plugins.plugin_service.disable_plugin", lambda name: False)
    headers = login("admin")
    response = client.post("/plugins/disable", params={"name": "ghost"}, headers=headers)
    assert response.status_code == 404
