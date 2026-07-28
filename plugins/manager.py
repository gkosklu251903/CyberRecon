from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from core.logger import error, info
from plugins.base import Plugin
from plugins.config import PluginConfig
from plugins.loader import PluginLoader
from plugins.registry import PluginRegistry


class PluginManager:
    """Manage plugin loading, execution, and status."""

    def __init__(self, plugin_dir: Path | None = None) -> None:
        self.plugin_dir = plugin_dir or Path(__file__).resolve().parent
        self.loader = PluginLoader(self.plugin_dir)
        self.registry = PluginRegistry()
        self.plugins: List[Plugin] = []
        self.config_loader = PluginConfig(Path(__file__).resolve().parents[1] / "config" / "plugins.yaml")
        self.config = self.config_loader.load()

    def load_plugins(self) -> List[Plugin]:
        self.plugins = []
        for plugin_cls in self.loader.discover():
            plugin = plugin_cls()
            if not self._is_enabled(plugin):
                continue
            self.plugins.append(plugin)
            self.registry.add(plugin)
            info(f"Loaded Plugin: {plugin.name} v{plugin.version}")
        return self.plugins

    def run_plugins(self, context: Any) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for plugin in self.plugins:
            if not getattr(plugin, "enabled", True):
                results.append({"name": plugin.name, "status": "disabled", "output": ""})
                continue

            try:
                output = plugin.run(context)
                results.append({"name": plugin.name, "status": "ok", "output": str(output)})
            except Exception as exc:  # pragma: no cover - defensive path
                error(f"Plugin Error: {plugin.name} -> {exc}")
                results.append({"name": plugin.name, "status": "error", "output": str(exc)})
                results.append(
                    {"name": plugin.name, "status": "skipped", "output": "Plugin skipped after error"}
                )
        if not results:
            results.append({"name": "No plugins", "status": "skipped", "output": "No plugins discovered"})
        return results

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
            {"name": plugin.name, "version": plugin.version, "enabled": getattr(plugin, "enabled", True)}
            for plugin in self.plugins
        ]

    def _plugin_slug(self, plugin: Plugin) -> str:
        return plugin.name.lower().replace(" ", "_")

    def _is_enabled(self, plugin: Plugin) -> bool:
        if not getattr(plugin, "enabled", True):
            return False
        slug = self._plugin_slug(plugin)
        if slug in self.config:
            return bool(self.config[slug])
        class_slug = plugin.__class__.__name__.lower()
        if class_slug in self.config:
            return bool(self.config[class_slug])
        return True

    def enable_plugin(self, name: str) -> bool:
        for plugin in self.plugins:
            if plugin.name.lower() == name.lower():
                plugin.enabled = True
                return True
        return False

    def disable_plugin(self, name: str) -> bool:
        for plugin in self.plugins:
            if plugin.name.lower() == name.lower():
                plugin.enabled = False
                return True
        return False
