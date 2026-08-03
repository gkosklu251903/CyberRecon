"""Item 3's ORM base - every table in database/models/ inherits from this and nothing
else, so a single `Base.metadata` (used by both `init_db()`'s create_all and Alembic's
autogenerate, see database/migrations/env.py) always sees every table.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


def new_id() -> str:
    """Every table's primary-key default - a bare hex UUID4, the same id shape
    dashboard/services/scan_service.py's pre-existing `uuid.uuid4().hex[:12]` scan ids
    already use (just not truncated, so there's room for every table without a
    per-table collision policy)."""
    return uuid.uuid4().hex


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc(value: datetime) -> datetime:
    """SQLite has no native timezone-aware datetime type - a `DateTime(timezone=True)`
    column round-trips as a naive datetime there (Postgres preserves tzinfo natively).
    Every service that does datetime arithmetic on a value read back from the ORM
    (e.g. computing `duration_seconds`) calls this first so `utc_now() - stored_value`
    doesn't raise `TypeError: can't subtract offset-naive and offset-aware datetimes`
    on SQLite while staying a no-op on Postgres."""
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
