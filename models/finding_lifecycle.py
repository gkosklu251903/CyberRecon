from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

STATUS_NEW = "NEW"
STATUS_ACTIVE = "ACTIVE"
STATUS_PERSISTENT = "PERSISTENT"
STATUS_RESOLVED = "RESOLVED"


@dataclass
class FindingLifecycle:
    """Tracks one finding's presence across every scan of a target (Ders 32 items 6/7):
    NEW the first time it's seen, ACTIVE the second, PERSISTENT from the third scan
    onward, RESOLVED the first scan it no longer appears in. `fingerprint` is the
    finding's stable identity across scans - see core/history/finding_comparator.py."""

    fingerprint: str
    target: str
    title: str
    category: str
    severity: str
    first_seen: str
    last_seen: str
    status: str
    occurrences: int = 0
    scan_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "fingerprint": self.fingerprint,
            "target": self.target,
            "title": self.title,
            "category": self.category,
            "severity": self.severity,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "status": self.status,
            "occurrences": self.occurrences,
            "scan_ids": list(self.scan_ids),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FindingLifecycle":
        return cls(
            fingerprint=data["fingerprint"],
            target=data.get("target", ""),
            title=data.get("title", ""),
            category=data.get("category", ""),
            severity=data.get("severity", ""),
            first_seen=data["first_seen"],
            last_seen=data["last_seen"],
            status=data.get("status", STATUS_NEW),
            occurrences=data.get("occurrences", 0),
            scan_ids=data.get("scan_ids", []),
        )
