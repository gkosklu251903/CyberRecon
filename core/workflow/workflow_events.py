"""Ders 44 item 9 - the Workflow Event System.

Every significant transition emits a WorkflowEvent onto a simple in-process EventBus.
workflow_logger.py subscribes to drive logs/workflow.log (item 15); the terminal
dashboard (item 14) subscribes to redraw progress; a future plugin system (item 9's
explicit forward-reference) can subscribe the same way without any of this module
changing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from core.workflow.workflow_state import utc_now_iso

EVENT_WORKFLOW_STARTED = "WORKFLOW_STARTED"
EVENT_STEP_STARTED = "STEP_STARTED"
EVENT_STEP_COMPLETED = "STEP_COMPLETED"
EVENT_STEP_FAILED = "STEP_FAILED"
EVENT_STEP_SKIPPED = "STEP_SKIPPED"
EVENT_STEP_RETRYING = "STEP_RETRYING"
EVENT_WORKFLOW_COMPLETED = "WORKFLOW_COMPLETED"
EVENT_WORKFLOW_FAILED = "WORKFLOW_FAILED"
EVENT_WORKFLOW_CANCELLED = "WORKFLOW_CANCELLED"

EVENT_TYPES = (
    EVENT_WORKFLOW_STARTED,
    EVENT_STEP_STARTED,
    EVENT_STEP_COMPLETED,
    EVENT_STEP_FAILED,
    EVENT_STEP_SKIPPED,
    EVENT_STEP_RETRYING,
    EVENT_WORKFLOW_COMPLETED,
    EVENT_WORKFLOW_FAILED,
    EVENT_WORKFLOW_CANCELLED,
)


@dataclass
class WorkflowEvent(object):
    type: str
    workflow_id: str
    message: str = ""
    step_id: Optional[str] = None
    timestamp: str = field(default_factory=utc_now_iso)
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "workflow_id": self.workflow_id,
            "message": self.message,
            "step_id": self.step_id,
            "timestamp": self.timestamp,
            "data": dict(self.data),
        }


class EventBus(object):
    """A minimal synchronous pub/sub bus - subscribers run inline, in subscription
    order, on the emitting thread. That's deliberate: workflow_logger.py must have
    written a line before the next step starts, not "eventually"."""

    def __init__(self) -> None:
        self._subscribers: List[Callable[[WorkflowEvent], None]] = []

    def subscribe(self, callback: Callable[[WorkflowEvent], None]) -> None:
        self._subscribers.append(callback)

    def emit(self, event: WorkflowEvent) -> None:
        for callback in self._subscribers:
            callback(event)
