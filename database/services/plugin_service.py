"""Item 12's Service layer for the `plugins` table - see database/models/plugin.py's
module docstring for the gap this closes: `plugins.manager.PluginManager` only ever
tracks enable/disable in-process, lost on restart. `sync_catalog` keeps this table's
`name`/`version`/`category` in step with whatever `PluginManager.list_plugins()`
currently discovers (adding new plugins, never deleting a row for one that's
temporarily missing) without touching an already-persisted `enabled` override;
`dashboard/services/plugin_service.py` is what actually calls this.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from database.models.plugin import Plugin
from database.repositories.plugin import PluginRepository
from database.session import session_scope


def _to_dict(plugin: Plugin) -> Dict[str, Any]:
    return {
        "id": plugin.id,
        "name": plugin.name,
        "version": plugin.version,
        "category": plugin.category,
        "enabled": plugin.enabled,
    }


def sync_catalog(discovered: List[Dict[str, Any]]) -> None:
    with session_scope() as session:
        repo = PluginRepository(session)
        for plugin in discovered:
            existing = repo.get_by_name(plugin["name"])
            if existing is not None:
                existing.version = plugin.get("version", existing.version)
                existing.category = plugin.get("category", existing.category)
            else:
                repo.create(
                    name=plugin["name"],
                    version=plugin.get("version", "0.0.0"),
                    category=plugin.get("category"),
                    enabled=bool(plugin.get("enabled", True)),
                )


def get_enabled_overrides() -> Dict[str, bool]:
    """`{plugin_name: enabled}` for every plugin this table has ever seen - what
    `dashboard/services/plugin_service.py.list_plugins()` overlays onto a fresh
    `PluginManager` listing so a persisted disable survives a process restart."""
    with session_scope() as session:
        return {plugin.name: plugin.enabled for plugin in PluginRepository(session).list()}


def set_enabled(name: str, enabled: bool) -> Optional[Dict[str, Any]]:
    with session_scope() as session:
        repo = PluginRepository(session)
        existing = repo.get_by_name(name)
        if existing is None:
            return None
        existing.enabled = enabled
        session.flush()
        return _to_dict(existing)
