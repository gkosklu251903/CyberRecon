from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict

from plugins.lifecycle import DISCOVERED

# Ders 35 item 13: capabilities a plugin declares it needs. Purely declarative - nothing
# in this codebase sandboxes a plugin from actually doing more than it declares - but
# defaulting every capability to False means a plugin author has to opt in explicitly,
# and PluginManager.list_plugins()/info() can surface what a plugin *claims* to need
# before anyone decides to trust it.
DEFAULT_PERMISSIONS: Dict[str, bool] = {"network": False, "filesystem": False, "subprocess": False}


class Plugin(ABC):
    """Base class for CyberRecon plugins."""

    name = "Plugin"
    version = "1.0"
    description = ""
    author = "CyberRecon"
    category = "custom"
    enabled = True
    permissions: Dict[str, bool] = dict(DEFAULT_PERMISSIONS)

    def __init__(self) -> None:
        # Ders 35 item 9's lifecycle status - PluginManager advances this as the plugin
        # moves through discovery/validation/registration/execution. Set on the instance
        # (not the class) so two loaded copies of the same plugin don't share one status.
        self.status: str = DISCOVERED

    def initialize(self, context: Any) -> None:
        """Ders 36 item 3's lifecycle: called once before run(). No-op by default -
        override to validate config or set up state. Raising here marks the plugin
        FAILED without run() ever being called (see plugins/manager.py.run_plugins)."""

    @abstractmethod
    def run(self, context: Any) -> Any:
        """Execute the plugin against a scan context."""

    def cleanup(self) -> None:
        """Ders 36 item 3's lifecycle: called once after run(), whether it succeeded or
        raised. No-op by default - override to release resources. A cleanup() failure is
        logged but never overturns an otherwise-successful run() result."""

    def metadata(self) -> Dict[str, Any]:
        """Ders 35 item 8's self-describing metadata - what a plugin is, without the
        caller needing to inspect its class."""
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "author": self.author,
            "category": self.category,
            "permissions": dict(self.permissions),
        }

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

    # Ders 45 item 6 - hooks into the two newer engines (Ders 43's DecisionEngine, Ders
    # 44's WorkflowEngine) that predate the plugin system's own event vocabulary. Wired
    # by core/workflow/workflow_manager.WorkflowManager and workflow_executor.py, the
    # same "call it if a plugin defines it, isolate errors, no-op by default" contract
    # as the scan-lifecycle hooks above.
    def on_workflow_started(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_workflow_finished(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_decision_created(self, *args: Any, **kwargs: Any) -> None:
        pass

    def on_report_created(self, *args: Any, **kwargs: Any) -> None:
        pass


class DNSPlugin(Plugin):
    """Ders 35 item 3's category base class - plugins that work with DNS-related data."""

    category = "dns"


class HTTPPlugin(Plugin):
    """Category base class for plugins that work with the raw HTTP request/response."""

    category = "http"


class TechPlugin(Plugin):
    """Category base class for plugins that work with detected technology/fingerprint data."""

    category = "technology"


class CustomPlugin(Plugin):
    """Category base class for user-authored plugins with no fixed data category."""

    category = "custom"
