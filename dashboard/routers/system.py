"""Ders 47 item 13 - the System API: `/system/info`, `/system/version`,
`/system/config`. `/system/config` is ADMIN-only and deliberately never includes
config/api.yaml's `security` section (secret_key, password hashes, API keys) - every
other route's config visibility is capped at VIEWER.
"""

from __future__ import annotations

import platform
import sys
from typing import Any, Dict

from fastapi import APIRouter, Depends

from core.config_loader import load_config
from core.constants import VERSION as CYBERRECON_VERSION
from core.distributed.coordinator import load_distributed_config
from core.workflow.workflow_manager import load_workflow_config
from dashboard.dependencies import require_role
from dashboard.routers.health import API_VERSION
from dashboard.schemas.common import StandardResponse
from dashboard.security.roles import ROLE_ADMIN, ROLE_VIEWER

router = APIRouter(prefix="/system", tags=["system"], dependencies=[Depends(require_role(ROLE_VIEWER))])


@router.get("/info", response_model=StandardResponse)
async def system_info() -> StandardResponse:
    data = {
        "python_version": sys.version.split()[0],
        "platform": platform.platform(),
        "cyberrecon_version": CYBERRECON_VERSION,
        "api_version": API_VERSION,
    }
    return StandardResponse.ok(data=data)


@router.get("/version", response_model=StandardResponse)
async def system_version() -> StandardResponse:
    return StandardResponse.ok(data={"cyberrecon_version": CYBERRECON_VERSION, "api_version": API_VERSION})


@router.get("/config", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ADMIN))])
async def system_config() -> StandardResponse:
    app_config = load_config()
    data: Dict[str, Any] = {
        "scan": {
            "mode": app_config.scan.mode,
            "parallel_enabled": app_config.scan.parallel.enabled,
            "parallel_max_workers": app_config.scan.parallel.max_workers,
        },
        "plugins_enabled": app_config.plugins.enabled,
        "logging_level": app_config.logging.level,
        "workflow": {key: value for key, value in load_workflow_config().items() if key not in ("steps",)},
        "distributed": load_distributed_config(),
    }
    return StandardResponse.ok(data=data)
