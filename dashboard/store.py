from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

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


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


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
    with _connect() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_level TEXT,
                total_risk_score INTEGER,
                created_at TEXT NOT NULL,
                completed_at TEXT,
                error TEXT,
                report_json_path TEXT,
                report_html_path TEXT,
                report_pdf_path TEXT,
                summary_json TEXT
            )
            """)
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
    with _connect() as conn:
        conn.execute(
            "INSERT INTO scans (id, target, status, created_at) VALUES (?, ?, ?, ?)",
            (scan_id, target, STATUS_QUEUED, _now()),
        )
    set_progress(scan_id, "queued", 0)


def update_scan(scan_id: str, **fields: Any) -> None:
    if not fields:
        return
    if "summary" in fields:
        fields["summary_json"] = json.dumps(fields.pop("summary"))
    columns = ", ".join(f"{key} = ?" for key in fields)
    values = list(fields.values()) + [scan_id]
    with _connect() as conn:
        conn.execute(f"UPDATE scans SET {columns} WHERE id = ?", values)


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
    update_scan(
        scan_id,
        status=STATUS_COMPLETED,
        completed_at=_now(),
        risk_level=risk_level,
        total_risk_score=total_risk_score,
        summary=summary,
        report_json_path=report_json_path,
        report_html_path=report_html_path,
        report_pdf_path=report_pdf_path,
    )
    set_progress(scan_id, "done")


def mark_failed(scan_id: str, error: str) -> None:
    update_scan(scan_id, status=STATUS_FAILED, completed_at=_now(), error=error)
    set_progress(scan_id, "failed", 100)


def mark_cancelled(scan_id: str) -> bool:
    scan = get_scan(scan_id)
    if not scan or scan["status"] not in ACTIVE_STATUSES:
        return False
    # Best-effort only: the underlying scan thread has no cancellation hook and will run
    # to completion in the background. This just stops the dashboard from waiting on it
    # / showing it as active - see the note in routes.py's DELETE handler.
    update_scan(scan_id, status=STATUS_CANCELLED, completed_at=_now())
    set_progress(scan_id, "cancelled", 100)
    return True


def get_scan(scan_id: str) -> Optional[Dict[str, Any]]:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    return _row_to_dict(row) if row else None


def list_scans(query: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    sql = "SELECT * FROM scans"
    params: List[Any] = []
    if query:
        sql += " WHERE target LIKE ? OR summary_json LIKE ? OR risk_level LIKE ?"
        like = f"%{query}%"
        params.extend([like, like, like])
    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)
    with _connect() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def delete_scan(scan_id: str) -> bool:
    with _connect() as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    with _progress_lock:
        _progress.pop(scan_id, None)
    return cursor.rowcount > 0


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
        "active_count": sum(1 for s in scans if s["status"] in ACTIVE_STATUSES),
    }


def _row_to_dict(row: sqlite3.Row) -> Dict[str, Any]:
    data = dict(row)
    raw_summary = data.pop("summary_json", None)
    data["summary"] = json.loads(raw_summary) if raw_summary else {}
    return data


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
