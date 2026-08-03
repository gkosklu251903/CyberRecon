"""Ders 47 item 9 - the Workflow API, a genuinely new HTTP face on Ders 44's
core/workflow/workflow_manager.WorkflowManager (nothing under dashboard/ called it
before this ders). Management-surface: run/resume/cancel require ANALYST or higher,
status only requires being logged in at all (VIEWER).
"""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, status

from core.workflow.workflow_manager import WorkflowValidationError
from dashboard.dependencies import require_role
from dashboard.schemas.common import StandardResponse
from dashboard.schemas.workflow import WorkflowCancelRequest, WorkflowResumeRequest, WorkflowRunRequest
from dashboard.security.roles import ROLE_ANALYST, ROLE_VIEWER
from dashboard.services import workflow_service

router = APIRouter(prefix="/workflow", tags=["workflow"])


@router.post("/run", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ANALYST))])
async def workflow_run(payload: WorkflowRunRequest) -> StandardResponse:
    configuration: Dict[str, Any] = {
        "ports": payload.ports,
        "port_range": payload.port_range,
        "report_formats": [item.strip() for item in payload.report_formats.split(",") if item.strip()],
        "offline": payload.offline,
        **payload.configuration,
    }
    try:
        data = workflow_service.start_run(payload.target, configuration)
    except WorkflowValidationError as error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(error)) from error
    return StandardResponse.ok(data=data, message="Workflow started")


@router.get("/status", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_VIEWER))])
async def workflow_status(target: str) -> StandardResponse:
    data = workflow_service.get_status(target)
    if data is None:
        raise HTTPException(status_code=404, detail=f"No workflow checkpoint found for {target!r}.")
    return StandardResponse.ok(data=data)


@router.post("/resume", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ANALYST))])
async def workflow_resume(payload: WorkflowResumeRequest) -> StandardResponse:
    data = workflow_service.start_resume(payload.target)
    if data["status"] == "not_found":
        raise HTTPException(status_code=404, detail=f"No workflow checkpoint found for {payload.target!r}.")
    return StandardResponse.ok(data=data, message="Workflow resuming")


@router.post("/cancel", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ANALYST))])
async def workflow_cancel(payload: WorkflowCancelRequest) -> StandardResponse:
    cancelled = workflow_service.cancel(payload.target)
    if not cancelled:
        raise HTTPException(status_code=404, detail=f"No workflow checkpoint found for {payload.target!r}.")
    return StandardResponse.ok(
        data={"target": payload.target, "status": "cancel_requested"}, message="Cancellation requested"
    )
