from __future__ import annotations

import importlib
import inspect
import sys
from pathlib import Path
from typing import List, Type

from plugins.base import Plugin


class PluginLoader:
    """Discover and load plugins from the plugins directory."""

    def __init__(self, plugin_dir: Path | None = None) -> None:
        self.plugin_dir = plugin_dir or Path(__file__).resolve().parent

    def discover(self) -> List[Type[Plugin]]:
        discovered: List[Type[Plugin]] = []
        if not self.plugin_dir.exists():
            return discovered

        base_dir = self.plugin_dir.resolve()
        root = base_dir.parent.resolve()
        if str(root) not in sys.path:
            sys.path.insert(0, str(root))

        for path in sorted(base_dir.rglob("*.py")):
            if path.name.startswith("_"):
                continue
            if path.name in {
                "__init__.py",
                "base.py",
                "loader.py",
                "manager.py",
                "registry.py",
                "config.py",
                "context.py",
                "lifecycle.py",
                "plugin_result.py",
                "plugin_logger.py",
                "manifest.py",
            }:
                continue
            if path.stem in {
                "__init__",
                "base",
                "loader",
                "manager",
                "registry",
                "config",
                "context",
                "lifecycle",
                "plugin_result",
                "plugin_logger",
                "manifest",
            }:
                continue
            try:
                module_name = ".".join(path.relative_to(base_dir).with_suffix("").parts)
                module = importlib.import_module(f"plugins.{module_name}")
            except Exception:
                continue

            for _, obj in inspect.getmembers(module, inspect.isclass):
                if obj is Plugin or not issubclass(obj, Plugin) or obj.__module__ != module.__name__:
                    continue
                discovered.append(obj)

        return discovered
