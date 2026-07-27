import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from plugins.manager import PluginManager
from plugins.examples.sample_plugin import ServerHeaderAnalyzerPlugin


def test_plugin_manager_loads_builtin_plugins():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.load_plugins()

    assert any(plugin.name == "Server Header Analyzer" for plugin in manager.plugins)


def test_plugin_manager_runs_plugin_and_collects_output():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.load_plugins()
    context = type("Context", (), {"headers": {"server": "Apache"}})()

    results = manager.run_plugins(context)

    assert any(result["name"] == "Server Header Analyzer" for result in results)
    assert any("Apache" in result["output"] for result in results)


def test_plugin_manager_skips_failed_plugin():
    manager = PluginManager(plugin_dir=Path("plugins"))
    manager.load_plugins()

    class BrokenPlugin(ServerHeaderAnalyzerPlugin):
        name = "Broken Plugin"

        def run(self, context):
            raise RuntimeError("boom")

    manager.plugins.append(BrokenPlugin())

    results = manager.run_plugins(type("Context", (), {"headers": {}})())

    assert any(result["name"] == "Broken Plugin" and result["status"] == "error" for result in results)
    assert any(result["status"] == "skipped" for result in results)
