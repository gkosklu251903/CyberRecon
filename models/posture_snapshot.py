from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict


@dataclass
class PostureSnapshot:
    """One scan's posture score/grade, permanently recorded (Ders 34 item 13) - the
    posture equivalent of models/scan_snapshot.ScanSnapshot, kept as its own tiny record
    (not the full ScanSnapshot) so a target's posture trend can be read back without
    re-reading every finding from every past scan."""

    scan_id: str
    target: str
    timestamp: str
    score: int
    grade: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scan_id": self.scan_id,
            "target": self.target,
            "timestamp": self.timestamp,
            "score": self.score,
            "grade": self.grade,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PostureSnapshot":
        return cls(
            scan_id=data["scan_id"],
            target=data.get("target", ""),
            timestamp=data["timestamp"],
            score=data.get("score", 0),
            grade=data.get("grade", "F"),
        )
