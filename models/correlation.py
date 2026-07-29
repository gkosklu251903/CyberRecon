from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Correlation:
    """A chain of independently-unremarkable findings that, together, indicate materially
    higher risk (Ders 31 item 3) - e.g. a public API plus a missing-authentication finding.
    `finding_titles` is what actually ties this back to real findings from this scan,
    rather than just restating the abstract rule that matched."""

    id: str
    label: str
    priority: str
    conditions: List[str] = field(default_factory=list)
    finding_titles: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "priority": self.priority,
            "conditions": list(self.conditions),
            "finding_titles": list(self.finding_titles),
        }
