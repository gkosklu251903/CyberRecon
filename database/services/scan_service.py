"""Item 12's Service layer for the `scans` table - the business logic
(get-or-create Target, duration computation) that sits between
`dashboard/services/scan_service.py` (which drives the actual scan pipeline) and
`database/repositories/scan.py` (which only ever talks in ORM rows). Every function
here opens and closes its own `database.session.session_scope()`, so a caller never
holds a `Session` across the pipeline's long-running scan work - matching item 15's
`POST /scans -> ScanService -> ScanRepository -> Database` flow: dashboard's HTTP layer
never touches a repository or a Session directly.

Every function returns plain dicts (not ORM instances) for the same reason
dashboard/store.py's functions always did: the caller (a FastAPI response, or the
existing scan pipeline) needs the data after this module's session has already closed.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from database.base import ensure_utc, utc_now
from database.models.scan import (
    ACTIVE_STATUSES,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_QUEUED,
    Scan,
)
from database.repositories.scan import ScanRepository
from database.repositories.target import TargetRepository
from database.session import session_scope
from models.target import Target as TargetValue


def _to_dict(scan: Scan) -> Dict[str, Any]:
    return {
        "id": scan.id,
        "target": scan.target,
        "target_id": scan.target_id,
        "workflow_id": scan.workflow_id,
        "status": scan.status,
        "risk_level": scan.risk_level,
        "total_risk_score": scan.total_risk_score,
        "duration_seconds": scan.duration_seconds,
        "created_at": ensure_utc(scan.created_at).isoformat() if scan.created_at else None,
        "completed_at": ensure_utc(scan.completed_at).isoformat() if scan.completed_at else None,
        "error": scan.error,
        "report_json_path": scan.report_json_path,
        "report_html_path": scan.report_html_path,
        "report_pdf_path": scan.report_pdf_path,
        "summary": scan.summary or {},
    }


def create_scan(scan_id: str, target: str, workflow_id: Optional[str] = None) -> Dict[str, Any]:
    with session_scope() as session:
        target_value = TargetValue(raw=target)
        target_row = TargetRepository(session).get_or_create(target_value.host, target_value.type)
        scan = ScanRepository(session).create(
            id=scan_id, target=target, target_id=target_row.id, workflow_id=workflow_id, status=STATUS_QUEUED
        )
        return _to_dict(scan)


def update_scan(scan_id: str, **fields: Any) -> Optional[Dict[str, Any]]:
    with session_scope() as session:
        scan = ScanRepository(session).update(scan_id, **fields)
        return _to_dict(scan) if scan else None


def mark_running(scan_id: str) -> Optional[Dict[str, Any]]:
    return update_scan(scan_id, status="running")


def mark_completed(
    scan_id: str,
    *,
    risk_level: str,
    total_risk_score: int,
    summary: Dict[str, Any],
    report_json_path: str,
    report_html_path: str,
    report_pdf_path: str,
) -> Optional[Dict[str, Any]]:
    with session_scope() as session:
        repo = ScanRepository(session)
        scan = repo.get_by_id(scan_id)
        if scan is None:
            return None
        completed_at = utc_now()
        duration = (completed_at - ensure_utc(scan.created_at)).total_seconds() if scan.created_at else None
        repo.update(
            scan_id,
            status=STATUS_COMPLETED,
            completed_at=completed_at,
            duration_seconds=duration,
            risk_level=risk_level,
            total_risk_score=total_risk_score,
            summary=summary,
            report_json_path=report_json_path,
            report_html_path=report_html_path,
            report_pdf_path=report_pdf_path,
        )
        return _to_dict(scan)


def mark_failed(scan_id: str, error: str) -> Optional[Dict[str, Any]]:
    return update_scan(scan_id, status=STATUS_FAILED, completed_at=utc_now(), error=error)


def mark_cancelled(scan_id: str) -> bool:
    with session_scope() as session:
        repo = ScanRepository(session)
        scan = repo.get_by_id(scan_id)
        if scan is None or scan.status not in ACTIVE_STATUSES:
            return False
        repo.update(scan_id, status=STATUS_CANCELLED, completed_at=utc_now())
        return True


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    with session_scope() as session:
        scan = ScanRepository(session).get_by_id(scan_id)
        return _to_dict(scan) if scan else None


def list_scans(query: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    with session_scope() as session:
        scans = ScanRepository(session).search(query=query, limit=limit)
        return [_to_dict(scan) for scan in scans]


def delete_scan(scan_id: str) -> bool:
    with session_scope() as session:
        return ScanRepository(session).delete(scan_id)


def stats() -> Dict[str, Any]:
    scans = list_scans(limit=100000)
    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for scan in scans:
        level = scan.get("risk_level")
        if level in severity_counts:
            severity_counts[level] += 1
    latest = scans[0] if scans else None
    return {
        "targets_scanned": len(scans),
        "severity_counts": severity_counts,
        "latest_scan": latest,
        "active_count": sum(1 for scan in scans if scan["status"] in ACTIVE_STATUSES),
    }
