from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

# Ders 42 item 2's OS split - every indicator is produced by exactly one platform's
# analyzer, never mixed.
PLATFORM_LINUX = "LINUX"
PLATFORM_WINDOWS = "WINDOWS"
PLATFORMS = (PLATFORM_LINUX, PLATFORM_WINDOWS)

# Item 5's indicator category vocabulary.
USER = "USER"
GROUP = "GROUP"
PERMISSION = "PERMISSION"
SUDO = "SUDO"
SUID = "SUID"
CAPABILITY = "CAPABILITY"
SERVICE = "SERVICE"
SCHEDULED_TASK = "SCHEDULED_TASK"
CRON = "CRON"
FILESYSTEM = "FILESYSTEM"
CONFIGURATION = "CONFIGURATION"
CREDENTIAL = "CREDENTIAL"

CATEGORIES = (
    USER,
    GROUP,
    PERMISSION,
    SUDO,
    SUID,
    CAPABILITY,
    SERVICE,
    SCHEDULED_TASK,
    CRON,
    FILESYSTEM,
    CONFIGURATION,
    CREDENTIAL,
)

# Item 9's explicit rule carried into the model itself: a scanner that only observes
# configuration can never honestly claim escalation happened - every indicator this
# engine produces is POTENTIAL, the same discipline models/vulnerability.Vulnerability
# and models/secret.Secret already follow. There is deliberately no CONFIRMED value here.
STATUS_POTENTIAL = "POTENTIAL"

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
CONFIDENCE_LOW = "LOW"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_LEVELS = (CONFIDENCE_LOW, CONFIDENCE_MEDIUM, CONFIDENCE_HIGH)


@dataclass
class MitreTechniqueRef:
    """Item 20's per-indicator MITRE reference - resolved from the category the evidence
    actually matched, never attached at random (item 20's explicit rule)."""

    id: str
    name: str
    tactic: str
    confidence: str
    source: str = "category_mapping"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "confidence": self.confidence,
            "source": self.source,
        }


@dataclass
class PrivilegeIndicator:
    """Item 4's PrivilegeIndicator model. `evidence` holds short human-readable facts
    ("Current user: student", "Member of group: docker", "Writable: /etc/cron.d/backup")
    rather than a second Evidence-graph node type (Ders 41's Evidence vocabulary is
    closed to 12 types and doesn't include USER/GROUP/PERMISSION) - this is how item 21's
    "why is this risky" chain is answered without changing that vocabulary."""

    id: str
    target: str
    platform: str
    category: str
    title: str
    description: str
    source: str
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0
    confidence_label: str = CONFIDENCE_LOW
    severity: str = "LOW"
    risk_score: int = 0
    risk_level: str = "LOW"
    mitre_techniques: List[MitreTechniqueRef] = field(default_factory=list)
    status: str = STATUS_POTENTIAL
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.platform not in PLATFORMS:
            raise ValueError(f"Unknown platform: {self.platform!r}")
        if self.category not in CATEGORIES:
            raise ValueError(f"Unknown privilege indicator category: {self.category!r}")
        if self.confidence_label not in CONFIDENCE_LEVELS:
            raise ValueError(f"Unknown confidence label: {self.confidence_label!r}")
        if self.severity not in SEVERITY_LEVELS:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "platform": self.platform,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "source": self.source,
            "evidence": list(self.evidence),
            "confidence": round(self.confidence, 2),
            "confidence_label": self.confidence_label,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "mitre_techniques": [technique.to_dict() for technique in self.mitre_techniques],
            "status": self.status,
            "metadata": dict(self.metadata),
        }
