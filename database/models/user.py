"""Item 4's User table.

A separate, deliberate addition alongside dashboard/security/users.py, not a
replacement for it: the JWT login flow (dashboard/routers/auth.py) keeps authenticating
against config/api.yaml's `security.users` list unchanged (small, static, YAML-defined -
that lesson's own docstring already explains why no database was needed there). This
table is the persistence half item 4 asks for - a queryable, restart-surviving record of
who exists - seeded from the same YAML by database/seed.py rather than the two ever
being expected to diverge.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, new_id, utc_now


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="VIEWER")
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    def __repr__(self) -> str:  # pragma: no cover
        return f"<User id={self.id!r} username={self.username!r} role={self.role!r}>"
