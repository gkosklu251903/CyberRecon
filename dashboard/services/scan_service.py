"""Item 6/7/8's Scan service layer.

Extracted from the pre-Ders-47 `dashboard/routes.py` monolith unchanged in behavior -
this is the exact same Scanner-driven single-target scan pipeline, just moved so
dashboard/routers/scan.py can stay a thin HTTP-shape-only layer over it.
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any, Dict, List, Optional

from core.config_loader import load_config
from core.history.history_manager import HistoryManager
from core.posture.posture_aggregator import PostureAggregator
from dashboard import store
from database.services import evidence_service, report_service
from models.target import Target
from reporting import build_report, save_html_report, save_json_report, save_pdf_report
from scanners.scanner import Scanner


def parse_ports(value: Optional[str]) -> Optional[List[int]]:
    if not value:
        return None
    ports: List[int] = []
    for item in value.split(","):
        item = item.strip()
        if item.isdigit() and 1 <= int(item) <= 65535:
            ports.append(int(item))
    return sorted(set(ports)) if ports else None


async def run_scan_job(
    scan_id: str, target: str, profile: Optional[str], ports: Optional[str], port_range: Optional[str]
) -> None:
    store.update_scan(scan_id, status=store.STATUS_RUNNING)
    store.set_progress(scan_id, "fetching", 0)

    dashboard_settings = store.load_settings()
    overrides: Dict[str, Any] = {
        "scanner": {
            "threads": dashboard_settings.get("threads"),
            "timeout": dashboard_settings.get("timeout"),
        }
    }
    config = load_config(profile=profile, overrides=overrides)
    scanner = Scanner(config)

    def progress_callback(stage: str) -> None:
        store.set_progress(scan_id, stage)

    try:
        result = await asyncio.to_thread(
            scanner.scan,
            target,
            ports=parse_ports(ports),
            port_range=port_range or None,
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
    history_target = Target(raw=target).host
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

    # Ders 49 item 16's "Rapor geçmişi" / Evidence persistence - one Report row per
    # format, and every core/ctf/evidence_manager.EvidenceManager item this scan already
    # built (report_payload["ctf"]["evidence"]) as real, queryable Evidence rows instead
    # of only ever living inside report.json (see database/models/evidence.py).
    report_service.record_report(scan_id, "json", str(json_path))
    report_service.record_report(scan_id, "html", str(html_path))
    report_service.record_report(scan_id, "pdf", str(pdf_path))

    evidence_items = report_payload.get("ctf", {}).get("evidence", [])
    if evidence_items:
        evidence_service.record_evidence(scan_id, evidence_items)


def create_scan(
    target: str, profile: Optional[str] = None, ports: Optional[str] = None, port_range: Optional[str] = None
) -> Dict[str, Any]:
    """Item 17's Background Task - fires the (long) scan off via asyncio.create_task and
    returns immediately with a queued id; the caller polls GET /scans/{id} (or the
    existing /ws/scan/{id} WebSocket) instead of blocking the request."""
    scan_id = uuid.uuid4().hex[:12]
    store.create_scan(scan_id, target)
    asyncio.create_task(run_scan_job(scan_id, target, profile, ports, port_range))
    return {"id": scan_id, "status": store.STATUS_QUEUED}


def list_scans(query: Optional[str] = None) -> List[Dict[str, Any]]:
    return store.list_scans(query=query)


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    scan = store.get_scan(scan_id)
    if not scan:
        return None
    scan["progress"] = store.get_progress(scan_id)
    return scan


def delete_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    scan = store.get_scan(scan_id)
    if not scan:
        return None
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
