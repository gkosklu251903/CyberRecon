from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Union

from sdk.finding import Finding


@dataclass
class PluginResult:
    """Ders 36 item 13 - what a plugin's run() returns. PluginManager.run_plugins()
    (plugins/manager.py) accepts this directly, a plain dict (Ders 35 style, for
    backward compatibility), or a bare string (pre-Ders-35 style) - detected
    structurally via `.to_dict()`, so the plugin engine never has to import from sdk/."""

    status: str = "completed"
    findings: List[Union[Finding, Dict[str, Any]]] = field(default_factory=list)
    data: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "findings": [
                finding.to_dict() if isinstance(finding, Finding) else finding for finding in self.findings
            ],
            "data": dict(self.data),
            "errors": list(self.errors),
            "metadata": dict(self.metadata),
        }
