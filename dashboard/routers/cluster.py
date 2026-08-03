"""Ders 47 item 12 - the Cluster API, an HTTP face on Ders 46's
core/distributed/coordinator.Coordinator (nothing under dashboard/ called it before this
ders). Read access requires VIEWER; restart-worker is a management action requiring
ADMIN.
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException

from dashboard.dependencies import require_role
from dashboard.schemas.cluster import RestartWorkerRequest
from dashboard.schemas.common import StandardResponse
from dashboard.security.roles import ROLE_ADMIN, ROLE_VIEWER
from dashboard.services import cluster_service

router = APIRouter(prefix="/cluster", tags=["cluster"])


@router.get("/status", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_VIEWER))])
async def cluster_status() -> StandardResponse:
    return StandardResponse.ok(data=cluster_service.cluster_status())


@router.get("/workers", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_VIEWER))])
async def cluster_workers() -> StandardResponse:
    workers: List[Dict[str, Any]] = cluster_service.list_workers()
    return StandardResponse.ok(data=workers, metadata={"count": len(workers)})


@router.post(
    "/restart-worker", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ADMIN))]
)
async def restart_worker(payload: RestartWorkerRequest) -> StandardResponse:
    if not cluster_service.restart_worker(payload.node_id):
        raise HTTPException(status_code=404, detail=f"No worker node {payload.node_id!r} registered.")
    return StandardResponse.ok(data={"node_id": payload.node_id, "status": "restarted"})
