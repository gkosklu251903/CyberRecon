"""Ders 47 item 11 - the Plugin API: `/plugins`, `/plugins/{name}`,
`/plugins/enable`, `/plugins/disable`. A new top-level surface alongside the
pre-existing (open, UI-facing) `/api/plugins` read-only listing - enable/disable are
genuinely new capability, gated at ANALYST or higher.
"""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException

from dashboard.dependencies import require_role
from dashboard.schemas.common import StandardResponse
from dashboard.security.roles import ROLE_ANALYST, ROLE_VIEWER
from dashboard.services import plugin_service

router = APIRouter(prefix="/plugins", tags=["plugins"])


@router.get("", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_VIEWER))])
async def list_plugins() -> StandardResponse:
    plugins: List[Dict[str, Any]] = plugin_service.list_plugins()
    return StandardResponse.ok(data=plugins, metadata={"count": len(plugins)})


@router.get("/{name}", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_VIEWER))])
async def get_plugin(name: str) -> StandardResponse:
    plugin = plugin_service.get_plugin(name)
    if plugin is None:
        raise HTTPException(status_code=404, detail=f"No plugin named {name!r}.")
    return StandardResponse.ok(data=plugin)


@router.post("/enable", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ANALYST))])
async def enable_plugin(name: str) -> StandardResponse:
    if not plugin_service.enable_plugin(name):
        raise HTTPException(status_code=404, detail=f"No plugin named {name!r}.")
    return StandardResponse.ok(data={"name": name, "enabled": True}, message=f"Enabled plugin {name}")


@router.post("/disable", response_model=StandardResponse, dependencies=[Depends(require_role(ROLE_ANALYST))])
async def disable_plugin(name: str) -> StandardResponse:
    if not plugin_service.disable_plugin(name):
        raise HTTPException(status_code=404, detail=f"No plugin named {name!r}.")
    return StandardResponse.ok(data={"name": name, "enabled": False}, message=f"Disabled plugin {name}")
