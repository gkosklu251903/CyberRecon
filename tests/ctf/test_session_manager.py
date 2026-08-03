import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.session_manager import SessionManager
from models.ctf_session import CTFSession
from models.evidence import PORT, Evidence


def test_next_session_id_starts_at_one(tmp_path):
    manager = SessionManager(directory=tmp_path)

    assert manager.next_session_id(year=2026) == "CTF-2026-001"


def test_create_and_save_then_load_round_trips(tmp_path):
    manager = SessionManager(directory=tmp_path)
    session = manager.create("lab.local")
    session.evidence.append(
        Evidence(
            id="E-001",
            type=PORT,
            source="TEST",
            location="80",
            description="Port 80 open",
            confidence=1.0,
            related_asset="lab.local",
            timestamp="2026-01-01T00:00:00Z",
        )
    )
    manager.save(session)

    loaded = manager.load(session.id)

    assert loaded is not None
    assert loaded.target == "lab.local"
    assert len(loaded.evidence) == 1
    assert loaded.evidence[0].type == PORT


def test_load_missing_session_returns_none(tmp_path):
    manager = SessionManager(directory=tmp_path)

    assert manager.load("CTF-2026-999") is None


def test_next_session_id_increments_after_existing_sessions(tmp_path):
    manager = SessionManager(directory=tmp_path)
    manager.save(CTFSession(id="CTF-2026-001", target="a", started_at="t", updated_at="t"))
    manager.save(CTFSession(id="CTF-2026-002", target="b", started_at="t", updated_at="t"))

    assert manager.next_session_id(year=2026) == "CTF-2026-003"


def test_list_sessions_returns_sorted_ids(tmp_path):
    manager = SessionManager(directory=tmp_path)
    manager.save(CTFSession(id="CTF-2026-002", target="b", started_at="t", updated_at="t"))
    manager.save(CTFSession(id="CTF-2026-001", target="a", started_at="t", updated_at="t"))

    assert manager.list_sessions() == ["CTF-2026-001", "CTF-2026-002"]


def test_latest_for_target_picks_most_recently_updated(tmp_path):
    manager = SessionManager(directory=tmp_path)
    manager.save(
        CTFSession(id="CTF-2026-001", target="lab.local", started_at="t", updated_at="2026-01-01T00:00:00Z")
    )
    manager.save(
        CTFSession(id="CTF-2026-002", target="lab.local", started_at="t", updated_at="2026-01-02T00:00:00Z")
    )

    latest = manager.latest_for_target("lab.local")

    assert latest.id == "CTF-2026-002"


def test_persistence_disabled_never_writes_to_disk(tmp_path):
    manager = SessionManager(directory=tmp_path, config={"session": {"persistence": False}})
    session = CTFSession(id="CTF-2026-001", target="lab.local", started_at="t", updated_at="t")

    manager.save(session)

    assert manager.list_sessions() == []
