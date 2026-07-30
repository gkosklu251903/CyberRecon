import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from plugins.context import PluginContext
from plugins.custom.example_plugin import ExampleReconPlugin
from plugins.manager import PluginManager


def test_example_recon_plugin_is_discovered_and_valid():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.load_plugins()

    names = {plugin.name for plugin in manager.plugins}
    assert "example_recon" in names

    result = manager.validate_plugin("example_recon")
    assert result["valid"] is True
    assert result["errors"] == []


def test_example_recon_plugin_produces_one_info_finding_end_to_end():
    """Runs it through the real PluginManager (not a bare fake context) since the
    rewritten SDK-based plugin now depends on `context.logger`/`context.config` being
    properly scoped in - the same "Ders 36 item 17" workflow `plugins run` uses."""
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [ExampleReconPlugin()]

    results = manager.run_plugins(PluginContext(target="example.com"))

    assert len(results) == 1
    result = results[0]
    assert result["status"] == "ok"
    assert result["target"] == "example.com"
    assert len(result["findings"]) == 1

    finding = result["findings"][0]
    assert finding["title"] == "Example Plugin Finding"
    assert finding["severity"] == "Info"
    assert finding["confidence"] == 100
    assert finding["category"] == "Plugin"
    assert result["data"]["message"] == "Plugin executed successfully against example.com"


def test_example_recon_plugin_status_lifecycle_reaches_completed():
    plugin = ExampleReconPlugin()
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.plugins = [plugin]

    manager.run_plugins(PluginContext(target="example.com"))

    assert plugin.status == "COMPLETED"
