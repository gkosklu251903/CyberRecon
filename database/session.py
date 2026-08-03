"""Item 2's database connection: Engine oluşturma / Session Factory / Connection Pool /
Transaction yönetimi, resolved from config/database.yaml (item 17) with the same
resilience convention every prior ders' YAML loader already uses - see
`resolve_database_url()`.
"""

from __future__ import annotations

import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Generator, Optional

import yaml
from sqlalchemy import create_engine
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from database.base import Base

REPO_ROOT = Path(__file__).resolve().parents[1]
DATABASE_CONFIG_PATH = REPO_ROOT / "config" / "database.yaml"

# Highest-precedence override for any deployment (container, CI, ...); overrides every
# field in config/database.yaml at once, the same role CYBERRECON_JWT_SECRET plays for
# config/api.yaml's `security.jwt.secret_key` (dashboard/config.py).
DATABASE_URL_ENV_VAR = "CYBERRECON_DATABASE_URL"
ENV_VAR = "CYBERRECON_ENV"


def load_database_config(path: Optional[Path] = None) -> Dict[str, Any]:
    resolved = path or DATABASE_CONFIG_PATH
    if not resolved.exists():
        return {}
    with resolved.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _sqlite_url(section: Dict[str, Any]) -> str:
    raw_path = section.get("path", "data/cyberrecon.db")
    db_path = Path(raw_path)
    if not db_path.is_absolute():
        db_path = REPO_ROOT / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{db_path}"


def _postgresql_url(section: Dict[str, Any]) -> str:
    user = section.get("user", "cyberrecon")
    password = section.get("password", "")
    host = section.get("host", "localhost")
    port = section.get("port", 5432)
    name = section.get("name", "cyberrecon")
    return f"postgresql+psycopg://{user}:{password}@{host}:{port}/{name}"


def resolve_database_url(
    config: Optional[Dict[str, Any]] = None, environ: Optional[Dict[str, str]] = None
) -> str:
    """Precedence: `CYBERRECON_DATABASE_URL` env var (any deployment) > config/database.yaml's
    `database` section when `CYBERRECON_ENV=production` > its `development` section
    otherwise - SQLite, zero setup, so a fresh checkout works without a Postgres server
    running, the same "just works" default every other config loader here already gives.
    """
    environ = environ if environ is not None else os.environ
    override = environ.get(DATABASE_URL_ENV_VAR)
    if override:
        return override

    config = config if config is not None else load_database_config()
    environment = environ.get(ENV_VAR, "development").strip().lower()
    section_name = "database" if environment == "production" else "development"
    section = config.get(section_name) or {}
    default_driver = "postgresql" if section_name == "database" else "sqlite"
    driver = str(section.get("driver", default_driver)).lower()

    if driver == "sqlite":
        return _sqlite_url(section)
    if driver in ("postgresql", "postgres"):
        return _postgresql_url(section)
    raise ValueError(f"Unsupported database driver: {driver!r}")


_engine: Optional[Engine] = None
_session_factory: Optional[sessionmaker] = None


def get_engine() -> Engine:
    """Item 2's cached, process-wide Engine + Connection Pool. Tests that need an
    isolated database build their own `create_engine(...)` instead of calling this -
    see tests/database/conftest.py."""
    global _engine
    if _engine is None:
        url = resolve_database_url()
        # SQLite connections are single-thread by default; FastAPI's threadpool-backed
        # sync routes hand a request to whichever worker thread is free, so this needs
        # relaxing - the ORM Session (not the raw connection) still keeps each request's
        # work isolated.
        connect_args = {"check_same_thread": False} if url.startswith("sqlite") else {}
        _engine = create_engine(url, future=True, connect_args=connect_args)
    return _engine


def get_session_factory() -> sessionmaker:
    """Item 2's Session Factory."""
    global _session_factory
    if _session_factory is None:
        _session_factory = sessionmaker(
            bind=get_engine(), autoflush=False, expire_on_commit=False, future=True
        )
    return _session_factory


def init_db(engine: Optional[Engine] = None) -> None:
    """Creates every table registered on `Base.metadata` if it doesn't already exist -
    the dev/test convenience path (mirrors dashboard/store.py's own `init_db()`). A real
    deployment's schema comes from Alembic (database/migrations/, item 13), not this
    function."""
    # Import side-effect: registers every model class on Base.metadata before
    # create_all runs, without this module needing a hardcoded model list to stay in
    # sync with database/models/.
    from database import models  # noqa: F401

    Base.metadata.create_all(bind=engine or get_engine())


@contextmanager
def session_scope(engine: Optional[Engine] = None) -> Generator[Session, None, None]:
    """Item 2's Transaction yönetimi - commits on a clean exit, rolls back and re-raises
    on any exception, always closes. The one context manager every
    `database/services/*.py` function opens its session through."""
    factory = (
        get_session_factory()
        if engine is None
        else sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)
    )
    session = factory()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency form of `session_scope()`: `db: Session = Depends(get_db)`."""
    with session_scope() as session:
        yield session


def reset_engine_cache() -> None:
    """Test-only: drops the cached engine/session-factory singletons so a test that
    changes `CYBERRECON_DATABASE_URL`/`CYBERRECON_ENV` gets a fresh engine instead of
    silently reusing whichever one an earlier test (or import) already created."""
    global _engine, _session_factory
    if _engine is not None:
        _engine.dispose()
    _engine = None
    _session_factory = None
