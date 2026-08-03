"""Item 9's Workflow API service - a thin async-safe face on Ders 44's
core/workflow/workflow_manager.WorkflowManager.

WorkflowManager.run() is a long, blocking, synchronous call (it drives every workflow
step, including a real network scan). Every function here that starts a run validates
synchronously (fast, local checks only - item 17 doesn't mean skipping validation, just
not blocking on the *scan itself*) and then offloads the actual run to a background
thread via asyncio.to_thread, mirroring dashboard/services/scan_service.py's own
pattern. Status is read back from WorkflowManager's own on-disk checkpoint (Ders 44 item
8), which already updates live as each step completes - no separate in-memory tracking
needed here.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, Dict, Optional

from core.workflow.workflow_manager import WorkflowManager, WorkflowValidationError
from database.services import workflow_service as db_workflow_service


def _manager() -> WorkflowManager:
    return WorkflowManager()


async def _run_in_background(
    manager: WorkflowManager, target: str, configuration: Dict[str, Any], resume: bool
) -> None:
    try:
        await asyncio.to_thread(manager.run, target, configuration, resume)
    except Exception:  # noqa: BLE001 - WorkflowManager.run() already persists a FAILED
        # state to its own checkpoint on failure; there's nothing further to surface here.
        pass


def start_run(target: str, configuration: Dict[str, Any]) -> Dict[str, Any]:
    manager = _manager()
    output_dir = Path(configuration.get("report_dir", "reports"))
    issues = manager.validator.validate(output_dir)
    if manager.validator.has_errors(issues):
        raise WorkflowValidationError(issues)

    asyncio.create_task(_run_in_background(manager, target, configuration, False))
    return {"target": target, "status": "started"}


def start_resume(target: str) -> Dict[str, Any]:
    manager = _manager()
    if manager.load_checkpoint(target) is None:
        return {"target": target, "status": "not_found"}
    asyncio.create_task(_run_in_background(manager, target, {}, True))
    return {"target": target, "status": "resuming"}


def _persist_history(state: Dict[str, Any]) -> None:
    """Ders 49 item 9 - upserts a persistent database/models/workflow.py row from the
    live on-disk checkpoint every time status is read, so the run's history survives
    past whenever core/workflow's own checkpoint file (data/workflow/checkpoints/) is
    eventually cleaned up. `progress` isn't a field WorkflowState.to_dict() carries
    directly - derived here the same way item 16's Workflow summary already counts
    completed/skipped steps as "done"."""
    steps = state.get("steps", {})
    total = len(steps)
    done = sum(1 for step in steps.values() if step.get("status") in ("COMPLETED", "SKIPPED"))
    progress = (done / total * 100) if total else 0.0
    db_workflow_service.upsert_from_state(
        state["workflow_id"],
        state["target"],
        state["status"],
        progress,
        started_at=state.get("started_at"),
        finished_at=state.get("finished_at"),
    )


def get_status(target: str) -> Optional[Dict[str, Any]]:
    state = _manager().status(target)
    if state is None:
        return None
    state_dict = state.to_dict()
    _persist_history(state_dict)
    return state_dict


def cancel(target: str) -> bool:
    return _manager().request_cancel(target)
