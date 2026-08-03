"""Item 6/7/8's Scan API - moved from the pre-Ders-47 `dashboard/routes.py` monolith
into its own router, calling dashboard/services/scan_service.py instead of talking to
dashboard/store.py directly. Paths and behavior are unchanged from before this ders -
dashboard/static/js/app.js's existing `fetch("/api/scan", ...)` calls keep working
unmodified. Left open (no auth) on purpose: this is the pre-existing local-dashboard
surface, not the new "management endpoint" surface item 4's default-authorized
boundary is about (see dashboard/routers/workflow.py/cluster.py/system.py for that).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException

from dashboard.schemas.scan import ScanCreateRequest
from dashboard.services import scan_service

router = APIRouter(prefix="/api", tags=["scan"])


@router.post("/scan", status_code=202)
async def create_scan(payload: ScanCreateRequest) -> Dict[str, Any]:
    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target is required.")
    return scan_service.create_scan(target, payload.profile, payload.ports, payload.port_range)


@router.get("/scans")
async def list_scans(q: Optional[str] = None) -> List[Dict[str, Any]]:
    return scan_service.list_scans(query=q)


@router.get("/scan/{scan_id}")
async def get_scan(scan_id: str) -> Dict[str, Any]:
    scan = scan_service.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return scan


@router.delete("/scan/{scan_id}")
async def delete_scan(scan_id: str) -> Dict[str, Any]:
    result = scan_service.delete_scan(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return result
