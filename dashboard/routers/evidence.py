"""Ders 49's Evidence API - `/evidence`, backed by database/models/evidence.py's table
instead of the client-side "download every completed scan's report.json" workaround
`frontend/src/api/evidence.ts` used before this ders (see [[project_ders48_dashboard]]).
Read access requires being logged in (VIEWER), the same boundary every other
management-surface router in this package already uses.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends

from dashboard.dependencies import require_role
from dashboard.schemas.common import StandardResponse
from dashboard.security.roles import ROLE_VIEWER
from database.services import evidence_service

router = APIRouter(prefix="/evidence", tags=["evidence"], dependencies=[Depends(require_role(ROLE_VIEWER))])


@router.get("", response_model=StandardResponse)
async def list_evidence(
    type: Optional[str] = None,  # noqa: A002 - matches the query param name, not a builtin shadow risk here
    severity: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> StandardResponse:
    rows: List[Dict[str, Any]] = evidence_service.list_evidence(
        type_=type, severity=severity, scan_id=scan_id
    )
    return StandardResponse.ok(data=rows, metadata={"count": len(rows)})
