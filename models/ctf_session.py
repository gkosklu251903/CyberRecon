from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from models.evidence import Evidence


@dataclass
class CTFSession:
    """Item 24's CTFSession - a CTF/lab engagement persisted across scans
    (core/ctf/session_manager.py), so `python main.py ctf resume <id>` (item 25) picks up
    exactly where a previous run left off instead of starting over. `findings` holds the
    already-dict-shaped notable results (vulnerability matches, secrets, flag candidates)
    this session has accumulated - nothing recomputed here, only aggregated."""

    id: str
    target: str
    started_at: str
    updated_at: str
    evidence: List[Evidence] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    progress: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)
    # Not one of the ders' listed fields, but necessary for `ctf resume` (item 25) to
    # re-scan the exact same target: `target` is the human-readable host label
    # (matching every other engine's `related_asset`/asset value), which loses a
    # non-default scheme/port a CTF/lab target often needs (e.g. http://10.10.x.x:8080).
    target_url: str = ""

    @property
    def evidence_count(self) -> int:
        return len(self.evidence)

    @property
    def findings_count(self) -> int:
        return len(self.findings)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "target": self.target,
            "target_url": self.target_url,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "evidence": [item.to_dict() for item in self.evidence],
            "evidence_count": self.evidence_count,
            "findings": list(self.findings),
            "findings_count": self.findings_count,
            "progress": dict(self.progress),
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CTFSession":
        return cls(
            id=data["id"],
            target=data["target"],
            target_url=data.get("target_url", ""),
            started_at=data["started_at"],
            updated_at=data["updated_at"],
            evidence=[Evidence(**item) for item in data.get("evidence", [])],
            findings=list(data.get("findings", [])),
            progress=dict(data.get("progress", {})),
            notes=list(data.get("notes", [])),
        )
