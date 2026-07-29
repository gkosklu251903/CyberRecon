from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from models.scan_snapshot import ScanSnapshot

DEFAULT_HISTORY_DIR = Path(__file__).resolve().parents[2] / "data" / "history"
SCANS_FILE = "scans.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class JsonFileStore:
    """Minimal, portable persistence for Ders 32's historical data (item 10) - a flat
    JSON array on disk, no database required. A `threading.Lock` per store keeps
    concurrent multi-target scans (Ders 30) from clobbering each other's writes; each
    process still reads-modifies-writes the whole file, so this is intentionally *not*
    meant to scale past the "local CLI tool" use case it's built for."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()

    def read_all(self) -> List[Dict[str, Any]]:
        with self._lock:
            return self._read_locked()

    def _read_locked(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        try:
            with self.path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (json.JSONDecodeError, OSError):
            return []
        return data if isinstance(data, list) else []

    def append(self, item: Dict[str, Any]) -> None:
        with self._lock:
            items = self._read_locked()
            items.append(item)
            self._write_locked(items)

    def write_all(self, items: List[Dict[str, Any]]) -> None:
        with self._lock:
            self._write_locked(items)

    def _write_locked(self, items: List[Dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("w", encoding="utf-8") as handle:
            json.dump(items, handle, indent=2, ensure_ascii=False)


class SnapshotManager:
    """Builds and persists ScanSnapshots (Ders 32 items 1/11) - the permanent record of
    each scan's risk score, severity breakdown, and tracked findings."""

    def __init__(self, history_dir: Optional[Path] = None) -> None:
        self.history_dir = history_dir or DEFAULT_HISTORY_DIR
        self.store = JsonFileStore(self.history_dir / SCANS_FILE)

    def build_snapshot(
        self,
        scan_id: str,
        target: str,
        scan_result: Dict[str, Any],
        findings: List[Dict[str, Any]],
        timestamp: Optional[str] = None,
    ) -> ScanSnapshot:
        decision_engine_report = scan_result.get("decision_engine", {}) or {}
        decision_report = scan_result.get("decision_report", {}) or {}
        intelligence_summary = (decision_report.get("intelligence", {}) or {}).get("summary", {}) or {}
        assets = (scan_result.get("passive_recon", {}) or {}).get("summary", {}) or {}

        severity_counts = {
            "Critical": intelligence_summary.get("critical", 0),
            "High": intelligence_summary.get("high", 0),
            "Medium": intelligence_summary.get("medium", 0),
            "Low": intelligence_summary.get("low", 0),
            "Info": intelligence_summary.get("info", 0),
        }

        return ScanSnapshot(
            scan_id=scan_id,
            target=target,
            timestamp=timestamp or utc_now_iso(),
            risk_score=decision_engine_report.get("overall_score", 0),
            risk_priority=decision_engine_report.get("overall_risk", "Unknown"),
            severity_counts=severity_counts,
            findings=findings,
            recommendations_count=len(decision_engine_report.get("recommendations", [])),
            assets=assets,
        )

    def save(self, snapshot: ScanSnapshot) -> None:
        self.store.append(snapshot.to_dict())

    def load_all(self, target: Optional[str] = None) -> List[ScanSnapshot]:
        raw = self.store.read_all()
        snapshots = [ScanSnapshot.from_dict(entry) for entry in raw]
        if target is not None:
            snapshots = [snapshot for snapshot in snapshots if snapshot.target == target]
        return sorted(snapshots, key=lambda snapshot: snapshot.timestamp)
