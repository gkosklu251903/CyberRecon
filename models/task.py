"""Ders 46 item 5 - the Task model for the Distributed Scan Engine.

A deliberately different, richer model than core/orchestrator/scan_job.ScanJob (which
itself once replaced an older models.task.Task): a ScanJob is "one target's unit of
work inside a single-machine multi-target run"; a Task is "one unit of work dispatched
to a specific cluster worker node" and needs fields ScanJob has no room for (`module`,
`priority`, `created_at`, `assigned_worker`). The terminal-status vocabulary is kept a
superset of ScanJobStatus (same COMPLETED/FAILED/TIMEOUT/CANCELLED meanings) so the two
models stay easy to reason about side by side; PENDING/ASSIGNED/RUNNING are this model's
own pre-execution states (a ScanJob only ever exists once already QUEUED for execution).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Optional

STATUS_PENDING = "PENDING"
STATUS_ASSIGNED = "ASSIGNED"
STATUS_RUNNING = "RUNNING"
STATUS_COMPLETED = "COMPLETED"
STATUS_FAILED = "FAILED"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_CANCELLED = "CANCELLED"

STATUSES = (
    STATUS_PENDING,
    STATUS_ASSIGNED,
    STATUS_RUNNING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_TIMEOUT,
    STATUS_CANCELLED,
)
TERMINAL_STATUSES = (STATUS_COMPLETED, STATUS_FAILED, STATUS_TIMEOUT, STATUS_CANCELLED)

PRIORITY_LOW = "LOW"
PRIORITY_MEDIUM = "MEDIUM"
PRIORITY_HIGH = "HIGH"
PRIORITY_CRITICAL = "CRITICAL"

PRIORITIES = (PRIORITY_LOW, PRIORITY_MEDIUM, PRIORITY_HIGH, PRIORITY_CRITICAL)
# Higher rank dispatches first (item 7's Task -> Priority -> Available Worker -> Dispatch).
PRIORITY_RANK = {label: rank for rank, label in enumerate(PRIORITIES)}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Task(object):
    """Item 5's Task model."""

    id: str
    target: str
    module: str = "scan"
    priority: str = PRIORITY_MEDIUM
    status: str = STATUS_PENDING
    created_at: str = field(default_factory=utc_now_iso)
    assigned_worker: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    attempts: int = 0
    result: Optional[Dict[str, Any]] = field(default=None, repr=False)
    error: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def mark_assigned(self, worker_id: str) -> None:
        self.status = STATUS_ASSIGNED
        self.assigned_worker = worker_id

    def mark_running(self) -> None:
        self.status = STATUS_RUNNING
        self.attempts += 1
        self.started_at = self.started_at or utc_now_iso()

    def mark_completed(self, result: Dict[str, Any]) -> None:
        self.status = STATUS_COMPLETED
        self.completed_at = utc_now_iso()
        self.result = result
        self.error = None

    def mark_failed(self, error: str) -> None:
        self.status = STATUS_FAILED
        self.completed_at = utc_now_iso()
        self.error = error

    def mark_timeout(self, reason: str) -> None:
        self.status = STATUS_TIMEOUT
        self.completed_at = utc_now_iso()
        self.error = reason

    def mark_cancelled(self) -> None:
        self.status = STATUS_CANCELLED
        self.completed_at = utc_now_iso()

    def to_dict(self, include_metadata: bool = False) -> Dict[str, Any]:
        payload = {
            "id": self.id,
            "target": self.target,
            "module": self.module,
            "priority": self.priority,
            "status": self.status,
            "created_at": self.created_at,
            "assigned_worker": self.assigned_worker,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "attempts": self.attempts,
            "error": self.error,
        }
        if include_metadata:
            # Excluded by default - may carry a live, non-JSON-safe object (see
            # core/distributed/coordinator.Coordinator.submit's `_target_obj`).
            payload["metadata"] = {
                key: value for key, value in self.metadata.items() if not key.startswith("_")
            }
        return payload
