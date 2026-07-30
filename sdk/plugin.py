from __future__ import annotations

from typing import Any, Dict

from plugins.base import Plugin as _Plugin
from sdk._version import SDK_VERSION


class BasePlugin(_Plugin):
    """Ders 36 item 3's developer-facing plugin base class - name/version/description
    plus the initialize() -> run() -> cleanup() lifecycle (item 3's DISCOVER ->
    INITIALIZE -> RUN -> RESULT -> CLEANUP). It *is* a plugins.base.Plugin (that class
    already provides lifecycle status tracking, metadata(), permissions, and the
    on_before_scan/on_after_report pipeline hooks) - PluginLoader/PluginManager need no
    changes to discover, validate, or run a plugin written against this class instead.

    `run()` stays abstract (inherited, not redeclared here) - a subclass that doesn't
    implement it still can't be instantiated."""

    sdk_version = SDK_VERSION
    category = "custom"

    def initialize(self, context: Any) -> None:
        """Called once before run() - override to validate config or set up state.
        Raising here marks the plugin FAILED without run() ever being called."""
        super().initialize(context)

    def cleanup(self) -> None:
        """Called once after run(), whether it succeeded or raised - override to release
        resources. A cleanup() failure is logged but never overturns an otherwise-
        successful run() result."""
        super().cleanup()

    def metadata(self) -> Dict[str, Any]:
        payload = super().metadata()
        payload["sdk_version"] = self.sdk_version
        return payload
