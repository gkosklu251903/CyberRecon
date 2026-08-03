"""The rest of the pre-existing `/api/*` surface from the pre-Ders-47
`dashboard/routes.py` monolith (stats, history, posture, correlation, the original
read-only `/api/plugins` listing, settings, and the original per-scan report
download/view route) - moved unchanged so the existing UI keeps working exactly as
before. Left open (no auth) for the same reason as dashboard/routers/scan.py.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse

from core.history.history_manager import HistoryManager
from core.posture.posture_aggregator import PostureAggregator
from dashboard import store
from dashboard.services import report_service
from plugins.manager import PluginManager

router = APIRouter(prefix="/api", tags=["legacy"])


@router.get("/stats")
async def api_stats() -> Dict[str, Any]:
    return store.stats()


@router.get("/history/{target}")
async def api_history(target: str) -> Dict[str, Any]:
    """Ders 32 item 14: risk trend + new/resolved/persistent findings for a target."""
    history_manager = HistoryManager()
    return {
        "target": target,
        "scans": [snapshot.to_dict() for snapshot in history_manager.get_history(target)],
        "comparison": history_manager.compare(target),
    }


@router.get("/posture/{target}")
async def api_posture(target: str) -> Dict[str, Any]:
    """Ders 34 item 16: posture score/grade history + trend for a target."""
    posture_aggregator = PostureAggregator()
    return {
        "target": target,
        "snapshots": [snapshot.to_dict() for snapshot in posture_aggregator.get_snapshots(target)],
        "trend": posture_aggregator.posture_trend(target).to_dict(),
    }


@router.get("/scan/{scan_id}/correlation")
async def api_scan_correlation(scan_id: str) -> Dict[str, Any]:
    """Ders 33 item 14: the per-asset correlation breakdown already computed into that
    scan's saved report.json."""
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


@router.get("/plugins")
async def api_plugins() -> List[Dict[str, Any]]:
    plugin_manager = PluginManager()
    plugin_manager.load_plugins()
    return plugin_manager.list_plugins()


@router.get("/settings")
async def api_get_settings() -> Dict[str, Any]:
    return store.load_settings()


@router.post("/settings")
async def api_update_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    return store.save_settings(payload)


@router.get("/scan/{scan_id}/report/{fmt}")
async def api_download_report(scan_id: str, fmt: str, download: bool = False) -> FileResponse:
    if fmt not in report_service.REPORT_MEDIA_TYPES:
        raise HTTPException(status_code=404, detail="Unknown report format.")
    scan = store.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found.")
    path = report_service.report_file_path(scan_id, fmt)
    if path is None:
        raise HTTPException(status_code=404, detail="Report not available for this scan.")
    if download:
        filename = f"{scan['target'].replace('/', '_')}-{scan_id}.{fmt}"
        return FileResponse(path, media_type=report_service.REPORT_MEDIA_TYPES[fmt], filename=filename)
    return FileResponse(path, media_type=report_service.REPORT_MEDIA_TYPES[fmt])
