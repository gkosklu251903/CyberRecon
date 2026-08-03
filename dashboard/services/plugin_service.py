"""Item 11's Plugin API service - wraps plugins.manager.PluginManager.

Ders 49 item 10 closes the limitation this module's docstring used to describe: enable/
disable now also persist to database/models/plugin.py's `plugins` table (via
database/services/plugin_service.py), so a toggle survives a process restart - a fresh
`PluginManager()` still re-reads config/plugins.yaml's `enabled` flags from scratch, but
`_apply_persisted_overrides` layers the persisted state on top before anything sees it.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from database.services import plugin_service as db_plugin_service
from plugins.lifecycle import DISABLED, ENABLED
from plugins.manager import PluginManager


def _manager() -> PluginManager:
    manager = PluginManager()
    manager.load_plugins()
    return manager


def _apply_persisted_overrides(plugins: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    db_plugin_service.sync_catalog(plugins)
    overrides = db_plugin_service.get_enabled_overrides()
    for plugin in plugins:
        if plugin["name"] in overrides:
            plugin["enabled"] = overrides[plugin["name"]]
            plugin["status"] = ENABLED if plugin["enabled"] else DISABLED
    return plugins


def list_plugins() -> List[Dict[str, Any]]:
    return _apply_persisted_overrides(_manager().list_plugins())


def get_plugin(name: str) -> Optional[Dict[str, Any]]:
    plugin = _manager().info(name)
    if plugin is None:
        return None
    override = db_plugin_service.get_enabled_overrides().get(name)
    if override is not None:
        plugin["enabled"] = override
        plugin["status"] = ENABLED if override else DISABLED
    return plugin


def enable_plugin(name: str) -> bool:
    manager = _manager()
    enabled = manager.enable_plugin(name)
    if enabled:
        # sync_catalog first: `set_enabled` is a no-op on a name the `plugins` table
        # has never seen (e.g. this is the very first request touching that plugin).
        db_plugin_service.sync_catalog(manager.list_plugins())
        db_plugin_service.set_enabled(name, True)
    return enabled


def disable_plugin(name: str) -> bool:
    manager = _manager()
    disabled = manager.disable_plugin(name)
    if disabled:
        db_plugin_service.sync_catalog(manager.list_plugins())
        db_plugin_service.set_enabled(name, False)
    return disabled
