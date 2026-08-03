"""Item 12's Service layer for the `reports` table - see
database/services/scan_service.py's module docstring for the session/dict-return
conventions every `database/services/*.py` module shares.
"""

from __future__ import annotations

from typing import Any, Dict, List

from database.base import ensure_utc
from database.models.report import Report
from database.repositories.report import ReportRepository
from database.session import session_scope


def _to_dict(report: Report) -> Dict[str, Any]:
    return {
        "id": report.id,
        "scan_id": report.scan_id,
        "format": report.format,
        "path": report.path,
        "created_at": ensure_utc(report.created_at).isoformat() if report.created_at else None,
    }


def record_report(scan_id: str, fmt: str, path: str) -> Dict[str, Any]:
    """Create-or-update the one (scan_id, format) row - called once per format
    (json/html/pdf) right after `database.services.scan_service.mark_completed()`
    writes the same paths onto the scan row itself (see dashboard/services/
    scan_service.py's `run_scan_job`)."""
    with session_scope() as session:
        report = ReportRepository(session).upsert(scan_id, fmt, path)
        return _to_dict(report)


def list_reports_for_scan(scan_id: str) -> List[Dict[str, Any]]:
    with session_scope() as session:
        return [_to_dict(report) for report in ReportRepository(session).list_by_scan(scan_id)]
