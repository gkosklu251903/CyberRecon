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

