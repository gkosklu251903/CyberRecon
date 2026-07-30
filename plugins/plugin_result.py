from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PluginResult:
    """Ders 35 item 11's standardized plugin result - PluginManager.run_plugins builds
    one of these per plugin per run instead of an ad-hoc dict, so Scanner/CLI/dashboard
    never need to know a given plugin's internal return shape. `name`/`output` are kept
    in `to_dict()` alongside the ders's `plugin`/`data` naming for backward compatibility
    with the pre-Ders-35 dict shape (tests/test_plugins.py already asserts on
    `result["name"]`/`result["output"]`)."""

    plugin: str
    status: str
    target: str = ""
    output: str = ""
    findings: List[Dict[str, Any]] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.plugin,
            "plugin": self.plugin,
            "status": self.status,
            "target": self.target,
            "output": self.output,
            "findings": list(self.findings),
            "data": dict(self.data),
            "error": self.error,
        }
