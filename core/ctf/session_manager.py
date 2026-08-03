from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.ctf.evidence_manager import load_ctf_config
from models.ctf_session import CTFSession

DEFAULT_SESSIONS_DIR = Path(__file__).resolve().parents[2] / "data" / "ctf" / "sessions"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SessionManager:
    """Ders 41 items 24/25 - persists a CTFSession as one JSON file per session (the same
    "flat file, no database" philosophy core/history/snapshot_manager.JsonFileStore
    already uses), so `python main.py ctf resume <id>` picks up exactly where a previous
    run left off."""

    def __init__(self, directory: Optional[Path] = None, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_ctf_config()
        session_config = self.config.get("session", {})
        configured_dir = session_config.get("directory")
        self.directory = directory or (Path(configured_dir) if configured_dir else DEFAULT_SESSIONS_DIR)
        self.persistence_enabled: bool = session_config.get("persistence", True)
        self._lock = threading.Lock()

    def _path_for(self, session_id: str) -> Path:
        return self.directory / f"{session_id}.json"

    def next_session_id(self, year: Optional[int] = None) -> str:
        """Item 24's "CTF-2026-001" naming - year plus the next unused sequence number
        for that year, so session ids stay stable and sortable across a long engagement."""
        year = year or datetime.now(timezone.utc).year
        numbers: List[int] = []
        if self.directory.exists():
            for path in self.directory.glob(f"CTF-{year}-*.json"):
                try:
                    numbers.append(int(path.stem.rsplit("-", 1)[-1]))
                except ValueError:
                    continue
        return f"CTF-{year}-{max(numbers, default=0) + 1:03d}"

    def create(self, target: str, target_url: str = "") -> CTFSession:
        now = utc_now_iso()
        return CTFSession(
            id=self.next_session_id(), target=target, target_url=target_url, started_at=now, updated_at=now
        )

    def save(self, session: CTFSession) -> None:
        if not self.persistence_enabled:
            return
        with self._lock:
            self.directory.mkdir(parents=True, exist_ok=True)
            with self._path_for(session.id).open("w", encoding="utf-8") as handle:
                json.dump(session.to_dict(), handle, indent=2, ensure_ascii=False)

    def load(self, session_id: str) -> Optional[CTFSession]:
        path = self._path_for(session_id)
        if not path.exists():
            return None
        try:
            with path.open("r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (json.JSONDecodeError, OSError):
            return None
        return CTFSession.from_dict(data)

    def list_sessions(self) -> List[str]:
        if not self.directory.exists():
            return []
        return sorted(path.stem for path in self.directory.glob("CTF-*.json"))

    def latest_for_target(self, target: str) -> Optional[CTFSession]:
        sessions = [
            session for session in (self.load(session_id) for session_id in self.list_sessions()) if session
        ]
        matching = [session for session in sessions if session.target == target]
        return max(matching, key=lambda session: session.updated_at, default=None)
