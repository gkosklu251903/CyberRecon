from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.privilege.permission_analyzer import load_privilege_config
from models.privilege_indicator import CONFIDENCE_LOW, SEVERITY_LEVELS


@dataclass
class RawIndicatorCandidate:
    """The shape core/privilege/linux_analyzer.py and windows_analyzer.py both produce -
    a category-tagged fact plus enough context (item 21's `evidence` trail,
    `is_direct_evidence`/`matched_known_risk` for the confidence engine) for
    core/privilege/privilege_engine.py to turn it into a final PrivilegeIndicator. Never
    carries a confidence/severity/risk of its own - that's assigned once, centrally, so
    Linux and Windows findings are scored by exactly the same rules."""

    category: str
    title: str
    description: str
    evidence: List[str] = field(default_factory=list)
    is_direct_evidence: bool = True
    matched_known_risk: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)


DEFAULT_SEVERITY_BY_CATEGORY = {
    "SUDO": "HIGH",
    "SUID": "MEDIUM",
    "CAPABILITY": "HIGH",
    "SERVICE": "HIGH",
    "SCHEDULED_TASK": "HIGH",
    "CRON": "HIGH",
    "PERMISSION": "MEDIUM",
    "FILESYSTEM": "MEDIUM",
    "CONFIGURATION": "MEDIUM",
    "CREDENTIAL": "CRITICAL",
    "USER": "LOW",
    "GROUP": "MEDIUM",
}


class IndicatorClassifier:
    """Ders 42 item 17/18: assigns a PrivilegeIndicator's severity from its category -
    never from its confidence (item 18's explicit rule keeps them independent, e.g. a
    CRITICAL-severity/LOW-confidence "potential misconfiguration" is a valid, honest
    combination). A LOW-confidence indicator is still downgraded one severity tier, the
    same rule core/secrets/secret_classifier.py and core/vulnerability apply to theirs."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.severity_by_category: Dict[str, str] = self.config.get(
            "severity_by_category", DEFAULT_SEVERITY_BY_CATEGORY
        )
        self.downgrade_on_low: bool = self.config.get("severity_downgrade_on_low_confidence", True)

    def severity_for(self, category: str, confidence_label: str) -> str:
        base_severity = self.severity_by_category.get(category, "LOW")
        if self.downgrade_on_low and confidence_label == CONFIDENCE_LOW:
            return self._downgrade(base_severity)
        return base_severity

    def _downgrade(self, severity: str) -> str:
        if severity not in SEVERITY_LEVELS:
            return severity
        index = SEVERITY_LEVELS.index(severity)
        return SEVERITY_LEVELS[max(0, index - 1)]
