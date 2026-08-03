"""Item 5's Scan table - the persistent replacement for dashboard/store.py's raw-sqlite3
`scans` table (same rows, same meaning, now behind the ORM/Repository/Service layers
this ders adds). See database/services/scan_service.py for the read/write side.

Column-naming note: the lesson spec names this model's fields `started_at`/`finished_at`/
`risk_score`; this table instead reuses `created_at`/`completed_at`/`total_risk_score` -
the exact column names dashboard/store.py's schema and (downstream of it)
`dashboard/schemas`, every `dashboard/routers/*.py` response, and the Ders 48 React
dashboard's `frontend/src/types/api.ts` already all agree on. Renaming them would mean
a breaking API change for zero behavioral gain, so this is a deliberate rename-in-spec,
keep-in-practice choice, not an oversight - `duration_seconds` and `risk_level` are the
only genuinely new columns beyond what dashboard/store.py already tracked, plus the two
new foreign keys (`target_id`, `workflow_id`) this ders' relational model adds.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List, Optional

from sqlalchemy import JSON, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base, utc_now

if TYPE_CHECKING:
    from database.models.evidence import Evidence
    from database.models.report import Report
    from database.models.target import Target
    from database.models.workflow import Workflow

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"
STATUS_CANCELLED = "cancelled"
ACTIVE_STATUSES = (STATUS_QUEUED, STATUS_RUNNING)


class Scan(Base):
    __tablename__ = "scans"

    # Caller-supplied (dashboard/services/scan_service.py's existing `uuid.uuid4().hex[:12]`
    # scan ids), not a default= here - a Scan row is always created alongside the
    # in-memory scan job that already owns this id, never the other way around.
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    target: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    target_id: Mapped[Optional[str]] = mapped_column(ForeignKey("targets.id"), nullable=True)
    workflow_id: Mapped[Optional[str]] = mapped_column(ForeignKey("workflows.id"), nullable=True)

    status: Mapped[str] = mapped_column(String(20), nullable=False, default=STATUS_QUEUED, index=True)
    risk_level: Mapped[Optional[str]] = mapped_column(String(20), nullable=True)
    total_risk_score: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    report_json_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    report_html_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    report_pdf_path: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    summary: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now, nullable=False, index=True
    )
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    target_ref: Mapped[Optional["Target"]] = relationship(back_populates="scans")
    workflow: Mapped[Optional["Workflow"]] = relationship(back_populates="scans")
    reports: Mapped[List["Report"]] = relationship(back_populates="scan", cascade="all, delete-orphan")
    evidence: Mapped[List["Evidence"]] = relationship(back_populates="scan", cascade="all, delete-orphan")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Scan id={self.id!r} target={self.target!r} status={self.status!r}>"
