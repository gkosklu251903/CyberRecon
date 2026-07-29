from __future__ import annotations

from dataclasses import dataclass

# The 14 MITRE ATT&CK (Enterprise) tactics, in kill-chain order.
MITRE_TACTICS = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


@dataclass(frozen=True)
class MitreTactic:
    name: str

    def __post_init__(self) -> None:
        if self.name not in MITRE_TACTICS:
            raise ValueError(f"Unknown MITRE tactic: {self.name!r}")
