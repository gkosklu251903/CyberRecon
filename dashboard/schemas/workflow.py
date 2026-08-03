"""Item 9's Workflow API request shapes - a thin HTTP face on Ders 44's
core/workflow/workflow_manager.WorkflowManager, which already owns validation,
checkpointing, and step orchestration."""
from __future__ import annotations

from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class WorkflowRunRequest(BaseModel):
    target: str
    ports: str = ""
    port_range: str = ""
    report_formats: str = "json"
    offline: bool = True
    configuration: Dict[str, Any] = Field(default_factory=dict)


class WorkflowResumeRequest(BaseModel):
    target: str


class WorkflowCancelRequest(BaseModel):
    target: str
