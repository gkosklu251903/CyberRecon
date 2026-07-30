import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from plugins.base import Plugin
from sdk._version import SDK_VERSION
from sdk.plugin import BasePlugin


class _ConcretePlugin(BasePlugin):
    name = "concrete"
    version = "1.0.0"

    def run(self, context):
        return "ok"


def test_base_plugin_is_a_plugins_base_plugin():
    """A plugin written against sdk.plugin.BasePlugin is fully discoverable/runnable by
    the existing plugins.loader.PluginLoader / plugins.manager.PluginManager (Ders 36
    item 1's promise) - it *is* one, not a parallel type the engine needs to special-case."""
    assert issubclass(BasePlugin, Plugin)
    assert issubclass(_ConcretePlugin, Plugin)


def test_base_plugin_cannot_be_instantiated_without_run():
    with pytest.raises(TypeError):
        BasePlugin()  # abstract: run() is never overridden on BasePlugin itself


def test_concrete_subclass_can_be_instantiated():
    plugin = _ConcretePlugin()

    assert plugin.run(None) == "ok"


def test_sdk_version_is_stamped_on_the_instance_and_in_metadata():
    plugin = _ConcretePlugin()

    assert plugin.sdk_version == SDK_VERSION
    assert plugin.metadata()["sdk_version"] == SDK_VERSION


def test_default_initialize_and_cleanup_are_noop():
    plugin = _ConcretePlugin()

    plugin.initialize(context=None)
    plugin.cleanup()
