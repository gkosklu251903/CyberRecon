from __future__ import annotations

from plugins.plugin_logger import PluginLogger


def get_logger(plugin_name: str) -> PluginLogger:
    """Ders 36 item 11 - a standalone logger for manually testing a plugin outside
    PluginManager (e.g. a unit test, or exploring a plugin in a REPL). PluginManager
    already builds one of these per plugin automatically via `context.logger` during a
    real run - this is only for code that isn't going through PluginManager at all."""
    return PluginLogger(plugin_name)


__all__ = ["PluginLogger", "get_logger"]
