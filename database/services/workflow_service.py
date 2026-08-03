"""Item 12's Service layer for the `workflows` table - a persistent history alongside
core/workflow/workflow_manager.WorkflowManager's own on-disk checkpoints; see
database/models/workflow.py's module docstring for why both exist. `upsert_from_state`
is written to accept exactly the shape `core/workflow/workflow_state.WorkflowState.
to_dict()` already produces, so `dashboard/services/workflow_service.py` can call it
straight off a freshly-loaded checkpoint without reshaping anything.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from database.base import ensure_utc
from database.models.workflow import Workflow
from database.repositories.workflow import WorkflowRepository
from database.session import session_scope


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    return datetime.fromisoformat(value) if value else None


def _to_dict(workflow: Workflow) -> Dict[str, Any]:
    return {
        "id": workflow.id,
        "target": workflow.target,
        "status": workflow.status,
        "progress": workflow.progress,
        "started_at": ensure_utc(workflow.started_at).isoformat() if workflow.started_at else None,
        "finished_at": ensure_utc(workflow.finished_at).isoformat() if workflow.finished_at else None,
    }


def upsert_from_state(
    workflow_id: str, target: str, status: str, progress: float, **timestamps: Optional[str]
) -> Dict[str, Any]:
    fields = {
        "target": target,
        "status": status,
        "progress": progress,
        "started_at": _parse_iso(timestamps.get("started_at")),
        "finished_at": _parse_iso(timestamps.get("finished_at")),
    }
    with session_scope() as session:
        repo = WorkflowRepository(session)
        workflow = repo.get_by_id(workflow_id)
        workflow = (
            repo.update(workflow_id, **fields)
            if workflow is not None
            else repo.create(id=workflow_id, **fields)
        )
        return _to_dict(workflow)


def get_workflow(workflow_id: str) -> Optional[Dict[str, Any]]:
    with session_scope() as session:
        workflow = WorkflowRepository(session).get_by_id(workflow_id)
        return _to_dict(workflow) if workflow else None


def list_workflows(limit: int = 500) -> List[Dict[str, Any]]:
    with session_scope() as session:
        workflows = WorkflowRepository(session).list(limit=limit, order_by=Workflow.created_at.desc())
        return [_to_dict(workflow) for workflow in workflows]
