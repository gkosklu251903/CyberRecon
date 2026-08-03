"""Ders 44 item 15 - Workflow Log.

Subscribes to the WorkflowEvent bus (item 9) and appends one human-readable line per
event to logs/workflow.log, in the ders' own worked example's style ("10:01 Recon
Completed"). Deliberately a plain append-only text log, not JSON - `workflow status`/
`--format json` (item 18) already cover the machine-readable case from WorkflowState
directly.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

from core.workflow.workflow_events import (
    EVENT_STEP_COMPLETED,
    EVENT_STEP_FAILED,
    EVENT_STEP_RETRYING,
    EVENT_STEP_SKIPPED,
    EVENT_STEP_STARTED,
    EVENT_WORKFLOW_CANCELLED,
    EVENT_WORKFLOW_COMPLETED,
    EVENT_WORKFLOW_FAILED,
    EVENT_WORKFLOW_STARTED,
    WorkflowEvent,
)

DEFAULT_LOG_PATH = Path(__file__).resolve().parents[2] / "logs" / "workflow.log"

_MESSAGE_BY_EVENT = {
    EVENT_WORKFLOW_STARTED: "Workflow Started ({workflow_id}, target: {target})",
    EVENT_STEP_STARTED: "{step} Started",
    EVENT_STEP_COMPLETED: "{step} Completed",
    EVENT_STEP_FAILED: "{step} Failed: {message}",
    EVENT_STEP_SKIPPED: "{step} Skipped: {message}",
    EVENT_STEP_RETRYING: "{step} Retrying (attempt {attempt})",
    EVENT_WORKFLOW_COMPLETED: "Workflow Completed",
    EVENT_WORKFLOW_FAILED: "Workflow Failed: {message}",
    EVENT_WORKFLOW_CANCELLED: "Workflow Cancelled",
}


class WorkflowLogger(object):
    def __init__(self, path: Optional[Path] = None, enabled: bool = True) -> None:
        self.path = path or DEFAULT_LOG_PATH
        self.enabled = enabled

    def log(self, message: str) -> None:
        if not self.enabled:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now().strftime("%H:%M")
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(f"{timestamp} {message}\n")

    def on_event(self, event: WorkflowEvent) -> None:
        template = _MESSAGE_BY_EVENT.get(event.type, event.type)
        step_name = (event.data or {}).get("step_name", event.step_id or "")
        message = template.format(
            workflow_id=event.workflow_id,
            target=(event.data or {}).get("target", ""),
            step=step_name,
            message=event.message,
            attempt=(event.data or {}).get("attempt", ""),
        )
        self.log(message)
