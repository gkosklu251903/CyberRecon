from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from core.config_loader import available_profiles, load_config
from core.history.history_manager import HistoryManager
from core.posture.posture_aggregator import PostureAggregator
from dashboard import store
from dashboard.websocket import manager
from models.target import Target
from plugins.manager import PluginManager
from reporting import build_report, save_html_report, save_json_report, save_pdf_report
from scanners.scanner import Scanner

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

api_router = APIRouter(prefix="/api")
page_router = APIRouter()
ws_router = APIRouter()

REPORT_MEDIA_TYPES = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}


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


class ScanCreateRequest(BaseModel):
    target: str
    profile: Optional[str] = None
    ports: Optional[str] = None
    port_range: Optional[str] = None


def _parse_ports(value: Optional[str]) -> Optional[List[int]]:
    if not value:
        return None
    ports: List[int] = []
    for item in value.split(","):
        item = item.strip()
        if item.isdigit() and 1 <= int(item) <= 65535:
            ports.append(int(item))
    return sorted(set(ports)) if ports else None


async def _run_scan_job(scan_id: str, payload: ScanCreateRequest) -> None:
    store.update_scan(scan_id, status=store.STATUS_RUNNING)
    store.set_progress(scan_id, "fetching", 0)

    dashboard_settings = store.load_settings()
    overrides: Dict[str, Any] = {
        "scanner": {
            "threads": dashboard_settings.get("threads"),
            "timeout": dashboard_settings.get("timeout"),
        }
    }
    config = load_config(profile=payload.profile, overrides=overrides)
    scanner = Scanner(config)

    def progress_callback(stage: str) -> None:
        store.set_progress(scan_id, stage)

    try:
        result = await asyncio.to_thread(
            scanner.scan,
            payload.target,
            ports=_parse_ports(payload.ports),
            port_range=payload.port_range or None,
            progress_callback=progress_callback,
            scan_id=scan_id,
        )
    except Exception as exc:  # noqa: BLE001 - surfaced to the dashboard as a failed scan
        store.mark_failed(scan_id, str(exc))
        return

    current = store.get_scan(scan_id)
    if current and current["status"] == store.STATUS_CANCELLED:
        # A DELETE request landed while the scan was mid-flight - don't resurrect it.
        return

    history_manager = HistoryManager()
    history_target = Target(raw=payload.target).host
    history_manager.record(target=history_target, scan_result=result, scan_id=scan_id)
    historical = history_manager.compare(history_target)

    report_payload = build_report(
        result, historical=historical, lifecycles=history_manager.get_lifecycles(history_target)
    )
    scan_dir = store.REPORTS_DIR / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)

    json_path = save_json_report(report_payload, scan_dir / "report.json")
    html_path = save_html_report(report_payload, scan_dir / "report.html")
    pdf_path = save_pdf_report(report_payload, scan_dir / "report.pdf")

    posture = report_payload["security_posture"]["security_posture"]
    PostureAggregator().record_snapshot(
        scan_id=scan_id, target=history_target, score=posture["score"], grade=posture["grade"]
    )

    decision = result["decision_report"]
    open_ports = [p["port"] for p in result.get("port_report", {}).get("ports", []) if p["status"] == "OPEN"]
    summary = {
        "asset_summary": decision.get("asset_summary", {}),
        "findings": decision.get("findings", []),
        "recommendations": decision.get("recommendations", []),
        "technologies": [t["name"] for t in result.get("technology_report", {}).get("technologies", [])],
        "open_ports": open_ports,
        "owasp_top10": decision.get("owasp_top10", []),
    }

    store.mark_completed(
        scan_id,
        risk_level=decision.get("risk_level", "Unknown"),
        total_risk_score=decision.get("total_risk_score", 0),
        summary=summary,
        report_json_path=str(json_path),
        report_html_path=str(html_path),
        report_pdf_path=str(pdf_path),
    )


# --- REST API ---------------------------------------------------------------


@api_router.post("/scan", status_code=202)
async def create_scan(payload: ScanCreateRequest) -> Dict[str, Any]:
    target = payload.target.strip()
    if not target:
        raise HTTPException(status_code=400, detail="Target is required.")
    scan_id = uuid.uuid4().hex[:12]
    store.create_scan(scan_id, target)
    asyncio.create_task(_run_scan_job(scan_id, payload))
    return {"id": scan_id, "status": store.STATUS_QUEUED}


@api_router.get("/scans")
async def api_list_scans(q: Optional[str] = None) -> List[Dict[str, Any]]:
    return store.list_scans(query=q)


@api_router.get("/scan/{scan_id}")
async def api_get_scan(scan_id: str) -> Dict[str, Any]:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    scan["progress"] = store.get_progress(scan_id)
    return scan


@api_router.delete("/scan/{scan_id}")
async def api_delete_scan(scan_id: str) -> Dict[str, Any]:
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if scan["status"] in store.ACTIVE_STATUSES:
        store.mark_cancelled(scan_id)
        return {
            "id": scan_id,
            "status": "cancelled",
            "note": "Marked cancelled. Any HTTP requests the scan already issued will still "
            "complete in the background - CyberRecon has no mid-scan cancellation hook.",
        }
    store.delete_scan(scan_id)
    return {"id": scan_id, "status": "deleted"}


@api_router.get("/stats")
async def api_stats() -> Dict[str, Any]:
    return store.stats()


@api_router.get("/history/{target}")
async def api_history(target: str) -> Dict[str, Any]:
    """Ders 32 item 14: risk trend + new/resolved/persistent findings for a target,
    computed from the local scan-history JSON store (core/history/), independent of the
    dashboard's own SQLite scan log."""
    history_manager = HistoryManager()
    return {
        "target": target,
        "scans": [snapshot.to_dict() for snapshot in history_manager.get_history(target)],
        "comparison": history_manager.compare(target),
    }


@api_router.get("/posture/{target}")
async def api_posture(target: str) -> Dict[str, Any]:
    """Ders 34 item 16: posture score/grade history + trend for a target's dashboard
    widget - snapshots recorded once per scan in _run_scan_job, read back here rather
    than recomputed."""
    posture_aggregator = PostureAggregator()
    return {
        "target": target,
        "snapshots": [snapshot.to_dict() for snapshot in posture_aggregator.get_snapshots(target)],
        "trend": posture_aggregator.posture_trend(target).to_dict(),
    }


@api_router.get("/scan/{scan_id}/correlation")
async def api_scan_correlation(scan_id: str) -> Dict[str, Any]:
    """Ders 33 item 14: the per-asset correlation breakdown + correlation graph already
    computed into that scan's saved report.json by reporting.build_report - read back
    rather than recomputed, same as every other per-scan dashboard read."""
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    report_json_path = scan.get("report_json_path")
    if not report_json_path or not Path(report_json_path).exists():
        raise HTTPException(status_code=404, detail="Report not available for this scan yet.")

    with Path(report_json_path).open("r", encoding="utf-8") as handle:
        report_payload = json.load(handle)

    return {
        "scan_id": scan_id,
        "target": scan.get("target"),
        "asset_correlation": report_payload.get("asset_correlation", []),
        "correlation_graph": report_payload.get("correlation_graph", {"nodes": [], "edges": []}),
    }


@api_router.get("/plugins")
async def api_plugins() -> List[Dict[str, Any]]:
    plugin_manager = PluginManager()
    plugin_manager.load_plugins()
    return plugin_manager.list_plugins()


@api_router.get("/settings")
async def api_get_settings() -> Dict[str, Any]:
    return store.load_settings()


@api_router.post("/settings")
async def api_update_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    return store.save_settings(payload)


@api_router.get("/scan/{scan_id}/report/{fmt}")
async def api_download_report(scan_id: str, fmt: str, download: bool = False) -> FileResponse:
    if fmt not in REPORT_MEDIA_TYPES:
        raise HTTPException(status_code=404, detail="Unknown report format.")
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    path_value = scan.get(f"report_{fmt}_path")
    if not path_value:
        raise HTTPException(status_code=404, detail="Report not available for this scan.")
    path = Path(path_value)
    if not path.exists():
        raise HTTPException(status_code=404, detail="Report file missing on disk.")
    if download:
        # Export (item 10): force a one-click download with a friendly filename.
        filename = f"{scan['target'].replace('/', '_')}-{scan_id}.{fmt}"
        return FileResponse(path, media_type=REPORT_MEDIA_TYPES[fmt], filename=filename)
    # Report Viewer (item 7): no Content-Disposition, so the browser renders it inline
    # (iframe for HTML, native viewer for PDF/JSON).
    return FileResponse(path, media_type=REPORT_MEDIA_TYPES[fmt])


# --- Pages --------------------------------------------------------------------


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


# --- WebSocket ------------------------------------------------------------------


@ws_router.websocket("/ws/scan/{scan_id}")
async def scan_progress_ws(websocket: WebSocket, scan_id: str) -> None:
    await manager.connect(scan_id, websocket)
    try:
        await manager.stream_progress(scan_id, websocket)
    except WebSocketDisconnect:
        pass
    finally:
        manager.disconnect(scan_id, websocket)
