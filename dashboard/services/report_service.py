"""Item 10's Report API service.

A "report" and a "scan" share the same id in this dashboard (one report per completed
scan) - this module re-shapes dashboard/store.py's scan rows into report-shaped
responses rather than introducing a second, parallel report identity.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from dashboard import store

REPORT_MEDIA_TYPES = {"json": "application/json", "html": "text/html", "pdf": "application/pdf"}


def list_reports() -> List[Dict[str, Any]]:
    return [scan for scan in store.list_scans() if scan["status"] == store.STATUS_COMPLETED]


def get_report(report_id: str) -> Optional[Dict[str, Any]]:
    scan = store.get_scan(report_id)
    if not scan or scan["status"] != store.STATUS_COMPLETED:
        return None
    return scan


def report_file_path(report_id: str, fmt: str) -> Optional[Path]:
    if fmt not in REPORT_MEDIA_TYPES:
        return None
    scan = store.get_scan(report_id)
    if not scan:
        return None
    path_value = scan.get(f"report_{fmt}_path")
    if not path_value:
        return None
    path = Path(path_value)
    return path if path.exists() else None
