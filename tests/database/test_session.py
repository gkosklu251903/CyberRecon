import pytest
from sqlalchemy import text

from database.models.scan import Scan
from database.session import (
    get_engine,
    resolve_database_url,
    session_scope,
)


def test_resolve_database_url_env_override_wins_over_everything():
    url = resolve_database_url(
        config={"database": {"driver": "postgresql"}},
        environ={"CYBERRECON_DATABASE_URL": "sqlite:///:memory:", "CYBERRECON_ENV": "production"},
    )
    assert url == "sqlite:///:memory:"


def test_resolve_database_url_defaults_to_development_sqlite(tmp_path):
    config = {"development": {"driver": "sqlite", "path": str(tmp_path / "dev.db")}}
    url = resolve_database_url(config=config, environ={})
    assert url == f"sqlite:///{tmp_path / 'dev.db'}"


def test_resolve_database_url_production_uses_postgresql_section():
    config = {
        "database": {
            "driver": "postgresql",
            "host": "db.internal",
            "port": 5432,
            "name": "cyberrecon",
            "user": "cyberrecon",
            "password": "secret",
        }
    }
    url = resolve_database_url(config=config, environ={"CYBERRECON_ENV": "production"})
    assert url == "postgresql+psycopg://cyberrecon:secret@db.internal:5432/cyberrecon"


def test_resolve_database_url_rejects_unknown_driver():
    with pytest.raises(ValueError):
        resolve_database_url(config={"development": {"driver": "mongodb"}}, environ={})


def test_get_engine_is_cached_singleton():
    assert get_engine() is get_engine()


def test_session_scope_commits_on_success():
    with session_scope() as session:
        session.add(Scan(id="scan-commit", target="example.com"))

    with session_scope() as session:
        assert session.get(Scan, "scan-commit") is not None


def test_session_scope_rolls_back_on_exception():
    with pytest.raises(RuntimeError):
        with session_scope() as session:
            session.add(Scan(id="scan-rollback", target="example.com"))
            session.flush()
            raise RuntimeError("boom")

    with session_scope() as session:
        assert session.get(Scan, "scan-rollback") is None


def test_sqlite_engine_allows_cross_thread_use():
    # check_same_thread=False (database/session.py) - a plain query should not raise.
    with session_scope() as session:
        assert session.execute(text("SELECT 1")).scalar() == 1
