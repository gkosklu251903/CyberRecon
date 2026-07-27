from __future__ import annotations

from dataclasses import dataclass, field
from typing import List


@dataclass
class PluginRegistry:
    """In-memory registry for loaded plugins."""

    plugins: List[object] = field(default_factory=list)

    def add(self, plugin: object) -> None:
        self.plugins.append(plugin)

    def clear(self) -> None:
        self.plugins.clear()

    def list(self) -> List[object]:
        return list(self.plugins)
