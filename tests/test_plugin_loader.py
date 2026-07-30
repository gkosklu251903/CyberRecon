import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from plugins.loader import PluginLoader


def test_discover_finds_builtin_and_custom_plugins():
    """Ders 35 item 7: PluginLoader.discover() recurses into plugins/builtin/ and
    plugins/custom/ (it already rglobs the whole plugin_dir), picking up every concrete
    Plugin subclass regardless of which subdirectory it lives in."""
    loader = PluginLoader(Path("plugins"))

    discovered_names = {cls.__name__ for cls in loader.discover()}

    assert "DnsInsightPlugin" in discovered_names
    assert "HttpInsightPlugin" in discovered_names
    assert "TechnologyInsightPlugin" in discovered_names
    assert "HeadersInsightPlugin" in discovered_names
    assert "ExampleReconPlugin" in discovered_names
    assert "ServerHeaderAnalyzerPlugin" in discovered_names


def test_discover_excludes_engine_modules():
    """base.py/manager.py/loader.py/registry.py/config.py/context.py/lifecycle.py/
    plugin_result.py are the plugin *engine*, never plugin classes themselves."""
    loader = PluginLoader(Path("plugins"))

    discovered_names = {cls.__name__ for cls in loader.discover()}

    assert "Plugin" not in discovered_names
    assert "PluginManager" not in discovered_names
    assert "PluginRegistry" not in discovered_names


def test_discover_on_missing_directory_returns_empty():
    loader = PluginLoader(Path("plugins/does_not_exist"))

    assert loader.discover() == []
