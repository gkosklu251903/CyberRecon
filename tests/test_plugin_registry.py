import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from plugins.registry import PluginRegistry


def test_add_appends_to_registry():
    registry = PluginRegistry()

    registry.add("plugin-a")
    registry.add("plugin-b")

    assert registry.list() == ["plugin-a", "plugin-b"]


def test_list_returns_a_copy_not_the_internal_list():
    registry = PluginRegistry()
    registry.add("plugin-a")

    snapshot = registry.list()
    snapshot.append("plugin-b")

    assert registry.list() == ["plugin-a"]


def test_clear_empties_the_registry():
    registry = PluginRegistry()
    registry.add("plugin-a")

    registry.clear()

    assert registry.list() == []
