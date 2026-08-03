import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import pytest

from database.session import get_session_factory, init_db, reset_engine_cache


@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    """Every test gets its own SQLite file under tmp_path (never the real repo's
    data/cyberrecon.db) - mirrors tests/api/conftest.py's `isolated_store` fixture for
    dashboard/store.py's pre-existing sqlite3 database."""
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("CYBERRECON_DATABASE_URL", f"sqlite:///{db_path}")
    reset_engine_cache()
    init_db()
    yield
    reset_engine_cache()


@pytest.fixture
def db_session():
    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()
