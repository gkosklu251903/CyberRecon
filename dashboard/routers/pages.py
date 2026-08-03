"""The pre-existing server-rendered UI (Jinja2 pages + the live-progress WebSocket) -
moved from the pre-Ders-47 `dashboard/routes.py` monolith unchanged in behavior. Left
open (no auth): this is the local dashboard UI, not the item 4 "management endpoint"
surface - see the module docstring on dashboard/routers/scan.py for the same boundary
applied there.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from core.config_loader import available_profiles
from dashboard import store
from dashboard.websocket import manager
from plugins.manager import PluginManager

TEMPLATES_DIR = Path(__file__).resolve().parents[1] / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

page_router = APIRouter()
ws_router = APIRouter()


def _build_charts(report: Dict[str, Any]) -> Dict[str, Any]:
    severity_counts: Dict[str, int] = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for finding in report.get("findings", []):
        severity = finding.get("severity")
        if severity in severity_counts:
            severity_counts[severity] += 1

    port_risk_counts: Dict[str, int] = {}
    for port in report.get("ports", []):
        risk = port.get("service_info", {}).get("risk_level", "Unknown")
        port_risk_counts[risk] = port_risk_counts.get(risk, 0) + 1

    tech_category_counts: Dict[str, int] = {}
    for tech in report.get("technologies", []):
        category = tech.get("category", "Other")
        tech_category_counts[category] = tech_category_counts.get(category, 0) + 1

    return {
        "severity_counts": severity_counts,
        "severity_max": max(severity_counts.values() or [0]),
        "port_risk_counts": port_risk_counts,
        "port_risk_max": max(port_risk_counts.values() or [0]),
        "tech_category_counts": tech_category_counts,
        "tech_category_max": max(tech_category_counts.values() or [0]),
        "total_risk_score": report.get("risk", {}).get("total_score", 0),
    }


@page_router.get("/", response_class=HTMLResponse)
async def dashboard_home(request: Request) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        {
            "stats": store.stats(),
            "active_scans": [s for s in store.list_scans(limit=50) if s["status"] in store.ACTIVE_STATUSES],
            "recent_scans": store.list_scans(limit=8),
            "profiles": available_profiles(),
        },
    )


@page_router.get("/history", response_class=HTMLResponse)
async def history_page(request: Request, q: Optional[str] = None) -> HTMLResponse:
    return templates.TemplateResponse(
        request,
        "history.html",
        {"scans": store.list_scans(query=q), "query": q or ""},
    )


@page_router.get("/assets", response_class=HTMLResponse)
async def assets_page(request: Request) -> HTMLResponse:
    completed = [s for s in store.list_scans() if s["status"] == store.STATUS_COMPLETED]
    return templates.TemplateResponse(request, "assets.html", {"scans": completed})


@page_router.get("/settings", response_class=HTMLResponse)
async def settings_page(request: Request) -> HTMLResponse:
    plugin_manager = PluginManager()
    plugin_manager.load_plugins()
    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "settings": store.load_settings(),
            "plugins": plugin_manager.list_plugins(),
            "profiles": available_profiles(),
        },
    )


@page_router.get("/scan/{scan_id}", response_class=HTMLResponse)
async def scan_detail_page(request: Request, scan_id: str) -> HTMLResponse:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    scan["progress"] = store.get_progress(scan_id)

    report = None
    charts = None
    if scan["status"] == store.STATUS_COMPLETED and scan.get("report_json_path"):
        report_path = Path(scan["report_json_path"])
        if report_path.exists():
            report = json.loads(report_path.read_text(encoding="utf-8"))
            charts = _build_charts(report)

    return templates.TemplateResponse(
        request,
        "scan_detail.html",
        {"scan": scan, "report": report, "charts": charts},
    )


@ws_router.websocket("/ws/scan/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: str) -> None:
    await manager.connect(scan_id, websocket)
    try:
        await manager.stream_progress(scan_id, websocket)
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(scan_id, websocket)
