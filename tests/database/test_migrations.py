import os
import sqlite3
import subprocess
import sys

import pytest

from database.session import REPO_ROOT

pytestmark = pytest.mark.skipif(
    not (REPO_ROOT / "alembic.ini").exists(), reason="Alembic isn't set up in this checkout."
)


def _run_alembic(*args: str, db_path) -> subprocess.CompletedProcess:
    env = {**os.environ, "CYBERRECON_DATABASE_URL": f"sqlite:///{db_path}"}
    return subprocess.run(
        [sys.executable, "-m", "alembic", "-c", str(REPO_ROOT / "alembic.ini"), *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )


def _tables(db_path) -> set:
    conn = sqlite3.connect(db_path)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        return {row[0] for row in rows}
    finally:
        conn.close()


def test_alembic_upgrade_head_creates_every_table(tmp_path):
    db_path = tmp_path / "migration_test.db"

    result = _run_alembic("upgrade", "head", db_path=db_path)
    assert result.returncode == 0, result.stderr

    tables = _tables(db_path)
    for expected in ("users", "targets", "workflows", "scans", "reports", "evidence", "plugins", "tasks"):
        assert expected in tables


def test_alembic_downgrade_base_drops_every_table(tmp_path):
    db_path = tmp_path / "migration_test_down.db"
    _run_alembic("upgrade", "head", db_path=db_path)

    result = _run_alembic("downgrade", "base", db_path=db_path)
    assert result.returncode == 0, result.stderr

    tables = _tables(db_path) - {"alembic_version"}
    assert tables == set()
