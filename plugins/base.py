from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class Plugin(ABC):
    """Base class for CyberRecon plugins."""

    name = "Plugin"
    version = "1.0"
    enabled = True

    @abstractmethod
    def run(self, context: Any) -> Any:
        """Execute the plugin against a scan context."""

    # Optional lifecycle hooks. All default to no-op, so existing plugins that only
    # implement `run()` (the "after scan" hook, driven by PluginManager.run_plugins)
    # keep working unchanged. Override any of these to react to a specific pipeline
    # event instead - see PluginManager.run_hook and core/analyzer_manager.py.
    def on_before_scan(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_after_scan(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_before_analyzer(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_after_analyzer(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_before_report(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_after_report(self, *args: Any, **kwargs: Any) -> None:
        pass
