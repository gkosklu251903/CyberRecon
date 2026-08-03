"""Item 8's Evidence table - real persistence for what models/evidence.Evidence /
core/ctf/evidence_manager.EvidenceManager already build per-scan but, before this ders,
only ever wrote into that scan's report.json (`ctf.evidence`). The Ders 48 React
dashboard's Evidence page worked around the missing table by re-downloading every
completed scan's full report.json client-side (`frontend/src/api/evidence.ts` - see
[[project_ders48_dashboard]]); this table is the real source that page should read from
instead.

`type`/`severity`/`confidence` are promoted to real columns (exactly the three filters
`frontend/src/pages/EvidencePage.tsx` already offers) so filtering happens in SQL, not
by downloading every report; everything else models.evidence.Evidence.to_dict() carries
(source, location, description, related_asset, timestamp, fingerprint, status, notes,
tags) lives in `details` unchanged, so no fidelity is lost.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, Optional

from sqlalchemy import JSON, DateTime, Float, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import Base, new_id, utc_now

if TYPE_CHECKING:
    from database.models.scan import Scan


class Evidence(Base):
    __tablename__ = "evidence"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    scan_id: Mapped[str] = mapped_column(
        ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True
    )
    type: Mapped[str] = mapped_column(String(30), nullable=False, index=True)
    severity: Mapped[Optional[str]] = mapped_column(String(20), nullable=True, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, nullable=False)

    scan: Mapped["Scan"] = relationship(back_populates="evidence")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Evidence id={self.id!r} scan_id={self.scan_id!r} type={self.type!r}>"
