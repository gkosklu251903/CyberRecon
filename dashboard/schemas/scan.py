"""Item 6/7/8's Scan API request/response shapes.

`ScanCreateRequest` keeps its pre-existing field set (target/profile/ports/port_range) -
the working request shape the dashboard's scan pipeline (dashboard/services/
scan_service.py) already understood before this ders. It's a single-target,
Scanner-driven scan, distinct from the multi-step Workflow API (item 9,
dashboard/schemas/workflow.py) that runs through core/workflow/workflow_manager.
WorkflowManager instead.
"""

from __future__ import annotations

from typing import Optional

from pydantic import BaseModel


class ScanCreateRequest(BaseModel):
    target: str
    profile: Optional[str] = None
    ports: Optional[str] = None
    port_range: Optional[str] = None
