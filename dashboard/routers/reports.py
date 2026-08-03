"""Ders 47 item 10 - the Report API: `/reports`, `/reports/{id}`,
`/reports/{id}/download`. A new top-level surface (distinct from the pre-existing
`/api/scan/{id}/report/{fmt}` the UI already uses, which is left untouched for
compatibility) - read access requires being logged in (VIEWER).
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse

from dashboard.dependencies import require_role
from dashboard.schemas.common import StandardResponse
from dashboard.security.roles import ROLE_VIEWER
from dashboard.services import report_service

router = APIRouter(prefix="/reports", tags=["reports"], dependencies=[Depends(require_role(ROLE_VIEWER))])


@router.get("", response_model=StandardResponse)
async def list_reports() -> StandardResponse:
    reports: List[Dict[str, Any]] = report_service.list_reports()
    return StandardResponse.ok(data=reports, metadata={"count": len(reports)})


@router.get("/{report_id}", response_model=StandardResponse)
async def get_report(report_id: str) -> StandardResponse:
    report = report_service.get_report(report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="Report not found.")
    return StandardResponse.ok(data=report)


@router.get("/{report_id}/download")
async def download_report(report_id: str, fmt: str = "json") -> FileResponse:
    path = report_service.report_file_path(report_id, fmt)
    if path is None:
        raise HTTPException(status_code=404, detail="Report file not available in that format.")
    media_type = report_service.REPORT_MEDIA_TYPES[fmt]
    return FileResponse(path, media_type=media_type, filename=f"{report_id}.{fmt}")
