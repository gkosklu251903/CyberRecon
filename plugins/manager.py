from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.logger import error, info, warning
from plugins.base import Plugin
from plugins.config import PluginConfig
from plugins.context import PluginContext
from plugins.executor import DEFAULT_TIMEOUT_SECONDS, PluginTimeoutError, run_with_timeout
from plugins.lifecycle import COMPLETED, DISABLED, ENABLED, FAILED, REGISTERED, RUNNING, VALIDATED
from plugins.loader import PluginLoader
from plugins.manifest import load_manifest_for
from plugins.plugin_logger import PluginLogger
from plugins.plugin_result import PluginResult
from plugins.registry import PluginRegistry

# The Plugin SDK's own major version this build understands (Ders 36 item 19). Kept as a
# plain string here rather than importing sdk._version.SDK_VERSION - the plugin *engine*
# never depends on the developer-facing sdk/ package, only the reverse (sdk/plugin.py
# subclasses plugins.base.Plugin). A plugin's `sdk_version` only needs to agree on the
# major version to be considered compatible.
SUPPORTED_SDK_MAJOR_VERSION = "1"


class PluginManager:
    """Manage plugin discovery, validation, registration, execution, and status (Ders 35
    item 4; Ders 36 item 18 extends validation) - Plugin Directory -> discover() ->
    validate() -> register() -> Available Plugins."""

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
        errors = self._validation_errors(plugin)
        for reason in errors:
            warning(f"Plugin validation failed: {plugin.__class__.__name__} - {reason}")
        return not errors

    def _validation_errors(self, plugin: Plugin) -> List[str]:
        """Ders 36 item 18's validation pipeline - metadata valid? BasePlugin compatible?
        required methods present? SDK version compatible? Every check here is cheap and
        non-destructive (no run() call), so it's safe to run before a plugin is ever
        registered or executed."""
        errors: List[str] = []

        if not isinstance(plugin, Plugin):
            return ["not a plugins.base.Plugin subclass"]
        if not getattr(plugin, "name", None) or plugin.name == Plugin.name:
            errors.append("has no distinct name")
        if not callable(getattr(plugin, "run", None)):
            errors.append("has no callable run()")

        try:
            metadata = plugin.metadata()
        except Exception as exc:  # pragma: no cover - defensive path
            errors.append(f"metadata() raised: {exc}")
        else:
            if not isinstance(metadata, dict) or not metadata.get("name") or not metadata.get("version"):
                errors.append("metadata() must return a dict with at least name/version")

        permissions = getattr(plugin, "permissions", {})
        if not isinstance(permissions, dict) or not all(isinstance(v, bool) for v in permissions.values()):
            errors.append("permissions must be a dict of booleans")

        sdk_version = getattr(plugin, "sdk_version", None)
        if sdk_version is not None and not self._sdk_version_compatible(sdk_version):
            errors.append(
                f"targets Plugin SDK v{sdk_version}, this build supports " f"v{SUPPORTED_SDK_MAJOR_VERSION}.x"
            )

        manifest = load_manifest_for(plugin.__class__)
        if manifest:
            if manifest.get("name") and manifest["name"] != plugin.name:
                warning(
                    f"Plugin {plugin.name}: manifest.yaml name {manifest['name']!r} "
                    f"does not match the class's name {plugin.name!r}"
                )
            if manifest.get("version") and manifest["version"] != plugin.version:
                warning(
                    f"Plugin {plugin.name}: manifest.yaml version {manifest['version']!r} "
                    f"does not match the class's version {plugin.version!r}"
                )

        return errors

    def _sdk_version_compatible(self, plugin_sdk_version: Any) -> bool:
        try:
            return str(plugin_sdk_version).split(".")[0] == SUPPORTED_SDK_MAJOR_VERSION
        except Exception:  # pragma: no cover - defensive path
            return True

    def validate_plugin(self, name: str) -> Dict[str, Any]:
        """Ders 36 item 17's `plugins validate <name>` CLI command - re-discovers plugins
        fresh (doesn't require load_plugins() to have run first) so a developer can
        validate a plugin they're actively editing without a full scan."""
        for plugin_cls in self.loader.discover():
            plugin = plugin_cls()
            if plugin.name.lower() == name.lower():
                errors = self._validation_errors(plugin)
                return {"name": plugin.name, "valid": not errors, "errors": errors}
        return {"name": name, "valid": False, "errors": ["no plugin with this name was discovered"]}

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

            plugin_context = self._scoped_context(context, plugin)
            plugin.status = RUNNING
            try:
                plugin.initialize(plugin_context)
            except Exception as exc:  # pragma: no cover - defensive path
                plugin.status = FAILED
                error(f"Plugin Initialize Error: {plugin.name} -> {exc}")
                results.append(
                    PluginResult(
                        plugin=plugin.name, status="error", target=target, output=str(exc), error=str(exc)
                    ).to_dict()
                )
                continue

            try:
                output = run_with_timeout(lambda: plugin.run(plugin_context), self._timeout_for(plugin))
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
            except PluginTimeoutError as exc:
                # Ders 45 item 10 - the plugin's worker thread is simply abandoned (daemon
                # cleanup on interpreter exit); Python cannot force-kill a running thread,
                # but the scan/workflow itself is never blocked past the timeout.
                plugin.status = FAILED
                error(f"Plugin Timeout: {plugin.name} -> {exc}")
                results.append(
                    PluginResult(
                        plugin=plugin.name, status="error", target=target, output=str(exc), error=str(exc)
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
            finally:
                try:
                    plugin.cleanup()
                except Exception as exc:  # pragma: no cover - defensive path
                    warning(f"Plugin Cleanup Error: {plugin.name} -> {exc}")

        if not results:
            results.append(
                PluginResult(
                    plugin="No plugins", status="skipped", target=target, output="No plugins discovered"
                ).to_dict()
            )
        return results

    def _scoped_context(self, context: Any, plugin: Plugin) -> Any:
        """Ders 36 items 4/10/11 - a plugin's `context.config` is *its own*
        config/plugins.yaml sub-section (not the whole file), and `context.logger` is a
        PluginLogger stamped with that plugin's name. Only applies when `context` is an
        actual PluginContext (dataclass) - the pre-Ders-35 style ad-hoc/duck-typed context
        objects some tests still pass in are returned unchanged."""
        if not isinstance(context, PluginContext):
            return context
        return dataclasses.replace(
            context, config=self.get_plugin_config(plugin), logger=PluginLogger(plugin.name)
        )

    def _extract_findings_and_data(self, output: Any) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """A plugin may return a plain value (legacy - informational `output` only), a
        raw dict with `findings`/`data` keys (Ders 35), or an sdk.result.PluginResult /
        sdk.finding.Finding-bearing structure (Ders 36) - detected structurally via
        `.to_dict()` rather than importing anything from sdk/, so the plugin engine never
        needs to know the SDK exists."""
        if hasattr(output, "to_dict") and callable(getattr(output, "to_dict", None)):
            output = output.to_dict()
        if not isinstance(output, dict):
            return [], {}

        raw_findings = output.get("findings") or []
        findings = [
            (
                finding.to_dict()
                if hasattr(finding, "to_dict") and callable(getattr(finding, "to_dict", None))
                else finding
            )
            for finding in raw_findings
        ]
        data = dict(output.get("data") or {})
        if not data:
            data = {k: v for k, v in output.items() if k not in ("findings", "errors", "status", "metadata")}
        plugin_errors = output.get("errors")
        if plugin_errors:
            data.setdefault("plugin_errors", plugin_errors)
        return findings, data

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

    def _timeout_for(self, plugin: Plugin) -> Optional[float]:
        """Ders 45 item 10/14 - a per-plugin `timeout` in its own config/plugins.yaml
        entry overrides the global default; `timeout_enabled: false` at the top level
        turns enforcement off entirely (e.g. for local debugging)."""
        if self.config.get("timeout_enabled", True) is False:
            return None
        entry = self._config_entry(plugin)
        if isinstance(entry, dict) and "timeout" in entry:
            return entry["timeout"]
        return self.config.get("timeout", DEFAULT_TIMEOUT_SECONDS)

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
