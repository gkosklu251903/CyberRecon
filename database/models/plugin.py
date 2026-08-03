"""Item 10's Plugin table - persistent enable/disable state.

dashboard/services/plugin_service.py's docstring notes a pre-existing limitation: a
fresh `PluginManager()` re-reads config/plugins.yaml's `enabled` flags from scratch, so
an API-triggered enable/disable "only affects plugin runs made through *that same*
manager instance, not future ones." This table is what closes that gap - a row's
`enabled` here overrides the YAML default and survives a process restart; see
database/services/plugin_service.py for how the two are merged.
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from database.base import Base, new_id, utc_now


class Plugin(Base):
    __tablename__ = "plugins"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    name: Mapped[str] = mapped_column(String(150), unique=True, index=True, nullable=False)
    version: Mapped[str] = mapped_column(String(30), nullable=False, default="0.0.0")
    category: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, onupdate=utc_now, nullable=False
    )

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Plugin id={self.id!r} name={self.name!r} enabled={self.enabled!r}>"
