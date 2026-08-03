import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from plugins.base import Plugin
from plugins.manager import PluginManager


class _FakeContext:
    def __init__(self, target="example.com"):
        self.target = target


class _EchoPlugin(Plugin):
    name = "echo"
    version = "1.0.0"

    def run(self, context):
        return {
            "data": {"target": context.target},
            "findings": [{"title": "Echo Finding", "severity": "Info"}],
        }


class _StringPlugin(Plugin):
    name = "string_plugin"

    def run(self, context):
        return "just a string, like the pre-Ders-35 plugins"


class _BrokenPlugin(Plugin):
    name = "broken"

    def run(self, context):
        raise RuntimeError("boom")


class _UnnamedPlugin(Plugin):
    def run(self, context):
        return "never registered"


def test_load_plugins_discovers_and_enables_real_builtin_plugins():
    manager = PluginManager(plugin_dir=Path("plugins"))

    manager.load_plugins()

    names = {plugin.name: plugin for plugin in manager.plugins}
    assert "dns" in names
    assert names["dns"].status == "ENABLED"
    assert names["dns"].enabled is True


def test_disabled_plugin_stays_visible_but_does_not_run():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.config = {"technology": {"enabled": False}}

    manager.load_plugins()

    technology = next(plugin for plugin in manager.plugins if plugin.name == "technology")
    assert technology.enabled is False
    assert technology.status == "DISABLED"

    results = manager.run_plugins(_FakeContext())
    technology_result = next(r for r in results if r["name"] == "technology")
    assert technology_result["status"] == "disabled"


def test_validate_rejects_plugin_with_default_name():
    manager = PluginManager(plugin_dir=Path("plugins"))

    assert manager._validate(_UnnamedPlugin()) is False
    assert manager._validate(_EchoPlugin()) is True


def test_run_plugins_extracts_findings_and_data_from_dict_return():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [_EchoPlugin()]

    results = manager.run_plugins(_FakeContext(target="example.com"))

    assert len(results) == 1
    result = results[0]
    assert result["plugin"] == "echo"
    assert result["status"] == "ok"
    assert result["target"] == "example.com"
    assert result["data"] == {"target": "example.com"}
    assert result["findings"] == [{"title": "Echo Finding", "severity": "Info"}]


def test_run_plugins_backward_compatible_with_plain_string_return():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [_StringPlugin()]

    results = manager.run_plugins(_FakeContext())

    assert results[0]["name"] == "string_plugin"
    assert results[0]["output"] == "just a string, like the pre-Ders-35 plugins"
    assert results[0]["findings"] == []


def test_run_plugins_isolates_a_failing_plugin():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [_BrokenPlugin(), _EchoPlugin()]

    results = manager.run_plugins(_FakeContext())

    broken_result = next(r for r in results if r["name"] == "broken")
    assert broken_result["status"] == "error"
    assert broken_result["error"] == "boom"
    assert any(r["name"] == "broken" and r["status"] == "skipped" for r in results)
    # The failing plugin must not stop the next plugin from running.
    assert any(r["name"] == "echo" and r["status"] == "ok" for r in results)


def test_get_plugin_config_returns_per_plugin_settings():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.config = {"echo": {"enabled": True, "timeout": 7}}

    assert manager.get_plugin_config(_EchoPlugin()) == {"enabled": True, "timeout": 7}


def test_get_plugin_config_empty_for_plain_bool_entry():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.config = {"echo": True}

    assert manager.get_plugin_config(_EchoPlugin()) == {}


def test_info_returns_metadata_or_none():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [_EchoPlugin()]

    metadata = manager.info("echo")
    assert metadata["name"] == "echo"
    assert "permissions" in metadata
    assert manager.info("does-not-exist") is None


def test_enable_and_disable_plugin_updates_status():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [_EchoPlugin()]

    assert manager.disable_plugin("echo") is True
    assert manager.plugins[0].enabled is False
    assert manager.plugins[0].status == "DISABLED"

    assert manager.enable_plugin("echo") is True
    assert manager.plugins[0].enabled is True
    assert manager.plugins[0].status == "ENABLED"

    assert manager.enable_plugin("does-not-exist") is False
