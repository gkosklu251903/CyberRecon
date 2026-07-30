from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from core.logger import error, info, warning
from plugins.base import Plugin
from plugins.config import PluginConfig
from plugins.lifecycle import COMPLETED, DISABLED, ENABLED, FAILED, REGISTERED, RUNNING, VALIDATED
from plugins.loader import PluginLoader
from plugins.plugin_result import PluginResult
from plugins.registry import PluginRegistry


class PluginManager:
    """Manage plugin discovery, validation, registration, execution, and status (Ders 35
    item 4) - Plugin Directory -> discover() -> validate() -> register() -> Available
    Plugins."""

    def __init__(self, plugin_dir: Path | None = None) -> None:
        self.plugin_dir = plugin_dir or Path(__file__).resolve().parent
        self.loader = PluginLoader(self.plugin_dir)
        self.registry = PluginRegistry()
        self.plugins: List[Plugin] = []
        self.config_loader = PluginConfig(Path(__file__).resolve().parents[1] / "config" / "plugins.yaml")
        self.config = self.config_loader.load()

    def load_plugins(self) -> List[Plugin]:
        """Discover -> validate -> register every plugin, keeping *all* of them (even
        disabled ones) visible in `self.plugins` so `list_plugins()`/`info()` can report a
        disabled plugin's status instead of hiding it entirely (Ders 35 items 5/6) -
        `run_plugins()` is what actually skips a disabled plugin's execution."""
        self.plugins = []
        self.registry.clear()
        for plugin_cls in self.loader.discover():
            plugin = plugin_cls()
            if not self._validate(plugin):
                continue
            plugin.status = VALIDATED

            plugin.enabled = self._is_enabled(plugin)
            plugin.status = REGISTERED
            self.registry.add(plugin)
            self.plugins.append(plugin)

            plugin.status = ENABLED if plugin.enabled else DISABLED
            if plugin.enabled:
                info(f"Loaded Plugin: {plugin.name} v{plugin.version}")
        return self.plugins

    def _validate(self, plugin: Plugin) -> bool:
        """Ders 35 item 4's "plugin doğrulama" - a plugin without a real name or a
        callable run() can't be registered. The loader already guarantees `Plugin`
        subclass-ness; this is the second, cheap check on top of that."""
        if not getattr(plugin, "name", None) or plugin.name == Plugin.name:
            warning(f"Plugin validation failed: {plugin.__class__.__name__} has no distinct name")
            return False
        if not callable(getattr(plugin, "run", None)):
            warning(f"Plugin validation failed: {plugin.__class__.__name__} has no run()")
            return False
        return True

    def run_plugins(self, context: Any) -> List[Dict[str, Any]]:
        target = getattr(context, "target", "")
        results: List[Dict[str, Any]] = []
        for plugin in self.plugins:
            if not getattr(plugin, "enabled", True):
                plugin.status = DISABLED
                results.append(
                    PluginResult(plugin=plugin.name, status="disabled", target=target, output="").to_dict()
                )
                continue

            plugin.status = RUNNING
            try:
                output = plugin.run(context)
                plugin.status = COMPLETED
                findings, data = self._extract_findings_and_data(output)
                results.append(
                    PluginResult(
                        plugin=plugin.name,
                        status="ok",
                        target=target,
                        output=str(output),
                        findings=findings,
                        data=data,
                    ).to_dict()
                )
            except Exception as exc:  # pragma: no cover - defensive path
                plugin.status = FAILED
                error(f"Plugin Error: {plugin.name} -> {exc}")
                results.append(
                    PluginResult(
                        plugin=plugin.name, status="error", target=target, output=str(exc), error=str(exc)
                    ).to_dict()
                )
                results.append(
                    PluginResult(
                        plugin=plugin.name,
                        status="skipped",
                        target=target,
                        output="Plugin skipped after error",
                    ).to_dict()
                )
        if not results:
            results.append(
                PluginResult(plugin="No plugins", status="skipped", target=target, output="No plugins discovered").to_dict()
            )
        return results

    def _extract_findings_and_data(self, output: Any) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """A plugin may return a plain value (legacy - treated as informational `output`
        only) or a dict with `findings`/`data` keys (Ders 35 item 11/17 - findings flow
        on to Correlation/Risk Engine, see reporting/report_generator.py)."""
        if isinstance(output, dict):
            findings = output.get("findings") or []
            data = output.get("data") or {k: v for k, v in output.items() if k != "findings"}
            return findings, data
        return [], {}

    def run_hook(self, hook_name: str, *args: Any, **kwargs: Any) -> None:
        """Call an optional lifecycle hook (e.g. "on_before_analyzer") on every enabled
        plugin that defines it. Errors are isolated per plugin, same as run_plugins."""
        for plugin in self.plugins:
            if not getattr(plugin, "enabled", True):
                continue
            hook = getattr(plugin, hook_name, None)
            if not callable(hook):
                continue
            try:
                hook(*args, **kwargs)
            except Exception as exc:  # pragma: no cover - defensive path
                error(f"Plugin Hook Error: {plugin.name}.{hook_name} -> {exc}")

    def list_plugins(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": plugin.name,
                "version": plugin.version,
                "enabled": getattr(plugin, "enabled", True),
                "status": plugin.status,
                "category": plugin.category,
            }
            for plugin in self.plugins
        ]

    def info(self, name: str) -> Optional[Dict[str, Any]]:
        """Ders 35 item 15's `plugins info <name>` - full metadata for one plugin, or
        None if nothing by that name is registered."""
        for plugin in self.plugins:
            if plugin.name.lower() == name.lower():
                payload = plugin.metadata()
                payload["enabled"] = getattr(plugin, "enabled", True)
                payload["status"] = plugin.status
                return payload
        return None

    def get_plugin_config(self, plugin: Plugin) -> Dict[str, Any]:
        """Ders 35 item 14 - a plugin's own config/plugins.yaml sub-section (e.g.
        `timeout`), beyond the plain `enabled` flag every plugin already has."""
        entry = self._config_entry(plugin)
        return dict(entry) if isinstance(entry, dict) else {}

    def _plugin_slug(self, plugin: Plugin) -> str:
        return plugin.name.lower().replace(" ", "_")

    def _config_entry(self, plugin: Plugin) -> Any:
        slug = self._plugin_slug(plugin)
        if slug in self.config:
            return self.config[slug]
        class_slug = plugin.__class__.__name__.lower()
        return self.config.get(class_slug)

    def _is_enabled(self, plugin: Plugin) -> bool:
        if not getattr(plugin, "enabled", True):
            return False
        entry = self._config_entry(plugin)
        if entry is None:
            return True
        if isinstance(entry, dict):
            return bool(entry.get("enabled", True))
        return bool(entry)

    def enable_plugin(self, name: str) -> bool:
        for plugin in self.plugins:
            if plugin.name.lower() == name.lower():
                plugin.enabled = True
                plugin.status = ENABLED
                return True
        return False

    def disable_plugin(self, name: str) -> bool:
        for plugin in self.plugins:
            if plugin.name.lower() == name.lower():
                plugin.enabled = False
                plugin.status = DISABLED
                return True
        return False
