from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from models.target import Target


class ScanJobStatus(str, Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    TIMEOUT = "TIMEOUT"
    CANCELLED = "CANCELLED"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class ScanJob:
    """One target's unit of work inside a multi-target run (Ders 29 item 3). Replaces
    the old models.task.Task - same role, but with the richer QUEUED/RUNNING/COMPLETED/
    FAILED/CANCELLED lifecycle the orchestrator needs, plus started_at/completed_at
    timestamps for scan history."""

    job_id: str
    target: Target
    status: ScanJobStatus = ScanJobStatus.QUEUED
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    attempts: int = 0
    duration: Optional[float] = None
    result: Optional[Dict[str, Any]] = field(default=None, repr=False)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    errors: List[str] = field(default_factory=list)

    def mark_running(self) -> None:
        self.status = ScanJobStatus.RUNNING
        self.started_at = _now_iso()

    def mark_completed(self, result: Dict[str, Any]) -> None:
        self.status = ScanJobStatus.COMPLETED
        self.completed_at = _now_iso()
        self.result = result
        self.findings = result.get("decision_engine", {}).get("priority_findings", [])

    def mark_failed(self, error: str) -> None:
        self.status = ScanJobStatus.FAILED
        self.completed_at = _now_iso()
        self.error = error
        self.errors.append(error)

    def mark_timeout(self, reason: str) -> None:
        """Distinct from mark_failed (Ders 30 item 4/5): a target that never answered in
        time is reported separately from one that errored outright, so a summary can
        show "2 Completed / 1 Timeout / 1 Failed" instead of lumping timeouts into a
        generic failure bucket."""
        self.status = ScanJobStatus.TIMEOUT
        self.completed_at = _now_iso()
        self.error = reason
        self.errors.append(reason)

    def mark_cancelled(self) -> None:
        self.status = ScanJobStatus.CANCELLED
        self.completed_at = _now_iso()

    def risk_level(self) -> Optional[str]:
        if not self.result:
            return None
        return self.result.get("decision_report", {}).get("risk_level")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "job_id": self.job_id,
            "target": self.target.value,
            "host": self.target.host,
            "status": self.status.value,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "attempts": self.attempts,
            "duration": self.duration,
            "risk": self.risk_level(),
            "findings_count": len(self.findings),
            "error": self.error,
            "errors": list(self.errors),
        }
