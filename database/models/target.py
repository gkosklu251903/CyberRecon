"""Item 6's Target table - the distinct hosts CyberRecon has ever been asked to scan,
one row per host regardless of how many times it's been scanned. `frontend/src/pages/
TargetsPage.tsx` currently derives this same view client-side from the scan list (no
`/targets` endpoint existed yet - see [[project_ders48_dashboard]]); this table is the
real, persistent source that view can move to.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, List

from sqlalchemy import DateTime, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base, new_id, utc_now

if TYPE_CHECKING:
    from database.models.scan import Scan

TARGET_TYPE_DOMAIN = "DOMAIN"
TARGET_TYPE_IP = "IP"
TARGET_TYPE_URL = "URL"


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    host: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False, default=TARGET_TYPE_DOMAIN)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scans: Mapped[List["Scan"]] = relationship(back_populates="target_ref")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Target id={self.id!r} host={self.host!r}>"
