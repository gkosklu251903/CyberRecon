"""Item 7's Report table - one row per (scan, format), the persistent catalog item 16's
"Rapor geçmişi" (report history) view reads from. A scan already carries its own
`report_{json,html,pdf}_path` columns (database/models/scan.py) for the existing
download endpoints (dashboard/routers/reports.py, dashboard/routers/legacy.py) - this
table doesn't replace that, it's the queryable-by-format, one-row-per-file history on
top of it, written alongside those columns by database/services/report_service.py.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base, new_id, utc_now

if TYPE_CHECKING:
    from database.models.scan import Scan

FORMAT_JSON = "json"
FORMAT_HTML = "html"
FORMAT_PDF = "pdf"


class Report(Base):
    __tablename__ = "reports"
    __table_args__ = (UniqueConstraint("scan_id", "format", name="uq_report_scan_format"),)

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    path: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="reports")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Report id={self.id!r} scan_id={self.scan_id!r} format={self.format!r}>"
