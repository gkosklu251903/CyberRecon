from __future__ import annotations

from typing import Any, Dict, Optional

from sdk.exceptions import PluginConfigurationError


class PluginConfig:
    """Ders 36 item 10's developer-facing config reader. Wraps `context.config`, which
    PluginManager already scopes to just this plugin's own config/plugins.yaml
    sub-section before handing the context to a plugin (see
    plugins/manager.py._scoped_context) - a plugin never sees any other plugin's
    settings, and never needs to know its own config-file key."""

    def __init__(self, data: Optional[Dict[str, Any]] = None) -> None:
        self._data: Dict[str, Any] = dict(data or {})

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def get_bool(self, key: str, default: bool = False) -> bool:
        return bool(self._data.get(key, default))

    def get_int(self, key: str, default: int = 0) -> int:
        value = self._data.get(key, default)
        try:
            return int(value)
        except (TypeError, ValueError) as exc:
            raise PluginConfigurationError(f"{key!r} must be an integer, got {value!r}") from exc

    def require(self, key: str) -> Any:
        if key not in self._data:
            raise PluginConfigurationError(f"missing required plugin config key: {key!r}")
        return self._data[key]

    @classmethod
    def from_context(cls, context: Any) -> "PluginConfig":
        return cls(getattr(context, "config", None))
