from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Union

from sdk.exceptions import PluginValidationError


class Severity(str, Enum):
    """Ders 36 item 6's standardized severity vocabulary - a plugin can't invent its own
    "critical!!"/"dangerous" labels, so every finding (built-in analyzer or plugin) speaks
    the same language downstream in Correlation/Risk/Posture. Values match the title-case
    strings the rest of the codebase already uses (config/risk.yaml's severity_points,
    models/finding_lifecycle.py, etc.) - `Severity.HIGH.value == "High"`."""

    INFO = "Info"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


@dataclass
class Finding:
    """Ders 36 item 5's standardized plugin finding. Once built, it flows into the same
    Correlation Engine -> Risk Engine -> Security Posture pipeline (item 14) a built-in
    analyzer's finding does - see reporting/report_generator.py's `_plugin_findings`,
    which scores any finding without a `risk` key straight off its declared severity.

    Deliberately has no field for a raw secret/credential value: `evidence` should
    describe *what* was found ("Missing Strict-Transport-Security header"), never paste
    the sensitive data itself into a report (item 8)."""

    title: str
    severity: Union[Severity, str]
    description: str = ""
    confidence: float = 0.7
    category: str = "Plugin"
    evidence: List[str] = field(default_factory=list)
    remediation: str = ""
    mitre: List[str] = field(default_factory=list)
    owasp: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def __post_init__(self) -> None:
        if not self.title:
            raise PluginValidationError("Finding.title is required")

        if not isinstance(self.severity, Severity):
            try:
                self.severity = Severity(str(self.severity).strip().title())
            except ValueError as exc:
                valid = ", ".join(s.value for s in Severity)
                raise PluginValidationError(
                    f"Finding.severity {self.severity!r} is not one of: {valid}"
                ) from exc

        if not 0.0 <= self.confidence <= 1.0:
            raise PluginValidationError(
                f"Finding.confidence must be between 0.0 and 1.0, got {self.confidence!r}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": round(self.confidence * 100),
            "category": self.category,
            "evidence": list(self.evidence),
            "remediation": self.remediation,
            "mitre_techniques": list(self.mitre),
            "owasp_top10": list(self.owasp),
            "metadata": dict(self.metadata),
        }
