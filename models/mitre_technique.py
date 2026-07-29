from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class MitreTechnique:
    id: str
    name: str
    tactic: str
    description: str = ""
    references: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "tactic": self.tactic,
            "description": self.description,
            "references": self.references,
        }
