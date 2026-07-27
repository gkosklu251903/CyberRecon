from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import yaml


class PluginConfig:
    """Load plugin configuration from YAML."""

    def __init__(self, config_path: Path | None = None) -> None:
        self.config_path = config_path or Path(__file__).resolve().parents[1] / "config" / "plugins.yaml"

    def load(self) -> Dict[str, Any]:
        if not self.config_path.exists():
            return {}
        with self.config_path.open("r", encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        return data.get("plugins", {})
