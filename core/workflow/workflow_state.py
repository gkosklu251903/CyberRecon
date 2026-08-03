"""Ders 44 item 2 - Workflow State.

Every workflow step carries one of these six statuses, tracked independently from the
overall workflow's own status (a workflow can be RUNNING while step 3 is COMPLETED and
step 4 is RUNNING). Kept intentionally separate from models/finding_lifecycle.py's
lifecycle vocabulary - that describes a *finding*'s life, this describes a *pipeline
step*'s.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

STATUS_NOT_STARTED = "NOT_STARTED"
STATUS_RUNNING = "RUNNING"
STATUS_COMPLETED = "COMPLETED"
STATUS_FAILED = "FAILED"
STATUS_SKIPPED = "SKIPPED"
STATUS_CANCELLED = "CANCELLED"

STATUSES = (
    STATUS_NOT_STARTED,
    STATUS_RUNNING,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_SKIPPED,
    STATUS_CANCELLED,
)

# Item 5's dependency rule: a step can start once every dependency lands in one of these
# statuses. SKIPPED counts as "satisfied" (a skipped Privilege Intelligence step must not
# block Decision Engine, item 4/5's diagram) - only FAILED/CANCELLED/NOT_STARTED/RUNNING
# actually block a dependent step.
SATISFIABLE_STATUSES = (STATUS_COMPLETED, STATUS_SKIPPED)
TERMINAL_STATUSES = (STATUS_COMPLETED, STATUS_FAILED, STATUS_SKIPPED, STATUS_CANCELLED)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class StepState(object):
    id: str
    name: str
    status: str = STATUS_NOT_STARTED
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    attempts: int = 0
    error: Optional[str] = None
    warnings: List[str] = field(default_factory=list)
    duration_seconds: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "attempts": self.attempts,
            "error": self.error,
            "warnings": list(self.warnings),
            "duration_seconds": self.duration_seconds,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "StepState":
        return cls(
            id=data["id"],
            name=data.get("name", data["id"]),
            status=data.get("status", STATUS_NOT_STARTED),
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            attempts=data.get("attempts", 0),
            error=data.get("error"),
            warnings=list(data.get("warnings", [])),
            duration_seconds=data.get("duration_seconds"),
        )


@dataclass
class WorkflowState(object):
    """Item 3's overall run state - one StepState per registered step (in declaration
    order, item 4), plus the workflow's own top-level status."""

    workflow_id: str
    target: str
    status: str = STATUS_NOT_STARTED
    steps: Dict[str, StepState] = field(default_factory=dict)
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    current_step: Optional[str] = None

    def step(self, step_id: str) -> StepState:
        return self.steps[step_id]

    def summary(self) -> Dict[str, Any]:
        """Item 16's Workflow Summary counts."""
        counts = {status: 0 for status in STATUSES}
        for step in self.steps.values():
            counts[step.status] = counts.get(step.status, 0) + 1
        warnings = sum(len(step.warnings) for step in self.steps.values())
        duration = None
        if self.started_at and self.finished_at:
            duration = (
                datetime.fromisoformat(self.finished_at) - datetime.fromisoformat(self.started_at)
            ).total_seconds()
        return {
            "status": self.status,
            "duration_seconds": duration,
            "total_steps": len(self.steps),
            "completed_steps": counts[STATUS_COMPLETED],
            "failed_steps": counts[STATUS_FAILED],
            "skipped_steps": counts[STATUS_SKIPPED],
            "warnings": warnings,
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workflow_id": self.workflow_id,
            "target": self.target,
            "status": self.status,
            "steps": {step_id: step.to_dict() for step_id, step in self.steps.items()},
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "current_step": self.current_step,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "WorkflowState":
        return cls(
            workflow_id=data["workflow_id"],
            target=data.get("target", ""),
            status=data.get("status", STATUS_NOT_STARTED),
            steps={
                step_id: StepState.from_dict(step_data)
                for step_id, step_data in data.get("steps", {}).items()
            },
            started_at=data.get("started_at"),
            finished_at=data.get("finished_at"),
            current_step=data.get("current_step"),
        )
