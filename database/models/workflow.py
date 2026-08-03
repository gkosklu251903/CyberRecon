"""Item 9's Workflow table - a persistent, queryable history of workflow runs
alongside core/workflow/workflow_manager.WorkflowManager's own on-disk JSON checkpoints
(data/workflow/checkpoints/*.json, which remain the live source of truth for a
*running* workflow's step-by-step state - see core/workflow/workflow_state.py). This
table is what survives a checkpoint file being cleaned up and what item 16's "Workflow
geçmişi" (workflow history) view reads from.

`target` is nullable: `id="default"` is database/seed.py's item 14 "Varsayılan workflow"
seed row - an empty NOT_STARTED template with no target, not a fabricated run - so the
dashboard has something to render before any real workflow has ever been started.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import DateTime, Float, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base, new_id, utc_now

if TYPE_CHECKING:
    from database.models.scan import Scan

STATUS_NOT_STARTED = "NOT_STARTED"
STATUS_RUNNING = "RUNNING"
STATUS_COMPLETED = "COMPLETED"
STATUS_FAILED = "FAILED"
STATUS_CANCELLED = "CANCELLED"


class Workflow(Base):
    __tablename__ = "workflows"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, default=new_id)
    target: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=STATUS_NOT_STARTED)
    progress: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scans: Mapped[List["Scan"]] = relationship(back_populates="workflow")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Workflow id={self.id!r} target={self.target!r} status={self.status!r}>"
