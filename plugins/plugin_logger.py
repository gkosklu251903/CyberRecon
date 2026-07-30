from __future__ import annotations

from typing import Any

import core.logger as _core_logger


class PluginLogger:
    """Per-plugin logging facade (Ders 36 item 11) - prefixes every message with the
    plugin's own name and forwards to core.logger, so a plugin author uses
    `context.logger.info(...)` instead of print() or reaching into CyberRecon's logging
    internals directly. PluginManager builds one of these per plugin per run (see
    plugins/manager.py's `_scoped_context`)."""

    def __init__(self, plugin_name: str) -> None:
        self.plugin_name = plugin_name

    def _prefixed(self, message: Any) -> str:
        # Parentheses, not square brackets: core.logger's console.print() interprets
        # `[...]` as Rich markup, so a bracketed plugin name would silently vanish (or
        # error, for a name Rich can't parse as a tag) instead of actually being logged.
        return f"({self.plugin_name}) {message}"

    def debug(self, message: Any) -> None:
        _core_logger.debug(self._prefixed(message))

    def info(self, message: Any) -> None:
        _core_logger.info(self._prefixed(message))

    def warning(self, message: Any) -> None:
        _core_logger.warning(self._prefixed(message))

    def error(self, message: Any) -> None:
        _core_logger.error(self._prefixed(message))
