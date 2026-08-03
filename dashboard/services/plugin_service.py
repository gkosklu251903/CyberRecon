"""Item 11's Plugin API service - wraps plugins.manager.PluginManager.

Enable/disable are process-local for the lifetime of one `PluginManager` instance, the
same pre-existing limitation `core/cli.py`'s `plugins enable`/`plugins disable` commands
already have (neither writes back to config/plugins.yaml) - a fresh PluginManager()
re-reads the YAML's `enabled` flags from scratch, so an API-triggered enable/disable
only affects plugin runs made through *that same* manager instance, not future ones.
Genuinely persisting a toggle to config/plugins.yaml is out of this ders' scope.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from plugins.manager import PluginManager


def _manager() -> PluginManager:
    manager = PluginManager()
    manager.load_plugins()
    return manager


def list_plugins() -> List[Dict[str, Any]]:
    return _manager().list_plugins()


def get_plugin(name: str) -> Optional[Dict[str, Any]]:
    return _manager().info(name)


def enable_plugin(name: str) -> bool:
    return _manager().enable_plugin(name)


def disable_plugin(name: str) -> bool:
    return _manager().disable_plugin(name)
