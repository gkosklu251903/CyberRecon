"""Ders 47's dashboard store - as of Ders 49, only settings (a handful of dashboard
preferences) and in-memory scan progress still live in this module's own small SQLite
file (output/dashboard.db). Every `scans` row now lives in database/models/scan.py's
table (config/database.yaml, SQLite in dev/test / PostgreSQL in prod) behind
database/services/scan_service.py - this module's create_scan/update_scan/
mark_*/get_scan/list_scans/delete_scan/stats functions are thin delegating wrappers
kept at their exact pre-Ders-49 signatures and return shapes so every caller
(dashboard/services/scan_service.py, dashboard/routers/*.py) needed zero changes. See
[[project_ders_lessons]] for why this is a real swap, not a stub.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

from database.services import scan_service as db_scan_service

# Kept inside output/ so it rides along with the existing .gitignore entry for that
# directory - no new ignore rule needed.
OUTPUT_DIR = Path(__file__).resolve().parents[1] / "output"
DB_PATH = OUTPUT_DIR / "dashboard.db"
REPORTS_DIR = OUTPUT_DIR / "dashboard"

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"
ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RUNNING)

# stage name -> (human label, coarse completion percent). Scanner.scan()'s optional
# progress_callback fires one of these stage names after each module boundary it
# already has - this is deliberately coarse (module-level, not per-request) rather than
# a deep refactor of every analyzer's internal thread pools.
STAGE_LABELS: Dict[str, tuple] = {
    "fetching": ("Fetching target", 5),
    "headers": ("Analyzing headers & technology", 15),
    "network": ("Network/DNS/SSL discovery", 25),
    "content": ("Content discovery", 35),
    "ports": ("Port/service scanning", 50),
    "web_analysis": ("Web analysis", 62),
    "secret_discovery": ("Secret discovery", 72),
    "api_discovery": ("API discovery", 82),
    "tech_fingerprint": ("CMS & framework fingerprint", 90),
    "auth_session": ("Authentication & session analysis", 95),
    "scoring": ("Scoring & building report", 97),
    "decision_engine": ("Correlating findings & scoring", 98),
    "plugins": ("Running plugins", 99),
    "done": ("Complete", 100),
}

_progress: Dict[str, Dict[str, Any]] = {}
_progress_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


DEFAULT_SETTINGS: Dict[str, Any] = {
    "threads": 50,
    "timeout": 5.0,
    "default_report_format": "html",
    "theme_default": "auto",
}


def init_db() -> None:
    # Item 15's "FastAPI artık verileri RAM yerine veritabanından okuyacak" - the
    # `scans` table (plus targets/reports/evidence/workflows/plugins/users) lives in
    # database/models/ now; a real deployment's schema comes from Alembic
    # (database/migrations/), this create_all() call is only the dev/test convenience
    # path, same as database.session.init_db()'s own docstring already explains.
    from database.session import init_db as init_persistence_db

    init_persistence_db()

    with _connect() as conn:
        conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)")


def load_settings() -> Dict[str, Any]:
    with _connect() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
    stored = {row["key"]: json.loads(row["value"]) for row in rows}
    return {**DEFAULT_SETTINGS, **stored}


def save_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    allowed = {key: value for key, value in payload.items() if key in DEFAULT_SETTINGS}
    with _connect() as conn:
        for key, value in allowed.items():
            conn.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, json.dumps(value)),
            )
    return load_settings()


def create_scan(scan_id: str, target: str) -> None:
    db_scan_service.create_scan(scan_id, target)
    set_progress(scan_id, "queued", 0)


def update_scan(scan_id: str, **fields: Any) -> None:
    if not fields:
        return
    db_scan_service.update_scan(scan_id, **fields)


def mark_completed(
    scan_id: str,
    *,
    risk_level: str,
    total_risk_score: int,
    summary: Dict[str, Any],
    report_json_path: str,
    report_html_path: str,
    report_pdf_path: str,
) -> None:
    db_scan_service.mark_completed(
        scan_id,
        risk_level=risk_level,
        total_risk_score=total_risk_score,
        summary=summary,
        report_json_path=report_json_path,
        report_html_path=report_html_path,
        report_pdf_path=report_pdf_path,
    )
    set_progress(scan_id, "done")


def mark_failed(scan_id: str, error: str) -> None:
    db_scan_service.mark_failed(scan_id, error)
    set_progress(scan_id, "failed", 100)


def mark_cancelled(scan_id: str) -> bool:
    # Best-effort only: the underlying scan thread has no cancellation hook and will run
    # to completion in the background. This just stops the dashboard from waiting on it
    # / showing it as active - see the note in routes.py's DELETE handler.
    cancelled = db_scan_service.mark_cancelled(scan_id)
    if cancelled:
        set_progress(scan_id, "cancelled", 100)
    return cancelled


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    return db_scan_service.get_scan(scan_id)


def list_scans(query: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    return db_scan_service.list_scans(query=query, limit=limit)


def delete_scan(scan_id: str) -> bool:
    deleted = db_scan_service.delete_scan(scan_id)
    with _progress_lock:
        _progress.pop(scan_id, None)
    return deleted


def stats() -> Dict[str, Any]:
    return db_scan_service.stats()


def set_progress(scan_id: str, stage: str, percent: Optional[int] = None) -> None:
    label, default_percent = STAGE_LABELS.get(stage, (stage, percent or 0))
    with _progress_lock:
        _progress[scan_id] = {
            "stage": stage,
            "label": label,
            "percent": percent if percent is not None else default_percent,
        }


def get_progress(scan_id: str) -> Dict[str, Any]:
    with _progress_lock:
        return dict(_progress.get(scan_id, {"stage": "unknown", "label": "Unknown", "percent": 0}))
