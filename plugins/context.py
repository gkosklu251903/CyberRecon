from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class PluginContext:
    """Context passed to each plugin during a scan."""

    target: str
    http: Any = None
    headers: Dict[str, Any] = field(default_factory=dict)
    ports: List[Any] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
