from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

# The 10 OWASP Top 10:2021 category ids.
OWASP_TOP10_IDS = ("A01", "A02", "A03", "A04", "A05", "A06", "A07", "A08", "A09", "A10")


@dataclass(frozen=True)
class OwaspCategory:
    id: str
    name: str
    description: str = ""
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "references": self.references,
        }
