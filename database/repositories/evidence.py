from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select

from database.models.evidence import Evidence
from database.repositories.base import BaseRepository


class EvidenceRepository(BaseRepository[Evidence]):
    model = Evidence

    def list_by_scan(self, scan_id: str) -> List[Evidence]:
        stmt = select(Evidence).where(Evidence.scan_id == scan_id).order_by(Evidence.created_at)
        return list(self.session.scalars(stmt).all())

    def search(
        self,
        *,
        type_: Optional[str] = None,
        severity: Optional[str] = None,
        scan_id: Optional[str] = None,
        limit: int = 2000,
    ) -> List[Evidence]:
        stmt = select(Evidence).order_by(Evidence.created_at.desc()).limit(limit)
        if type_:
            stmt = stmt.where(Evidence.type == type_)
        if severity:
            stmt = stmt.where(Evidence.severity == severity)
        if scan_id:
            stmt = stmt.where(Evidence.scan_id == scan_id)
        return list(self.session.scalars(stmt).all())

    def bulk_create(self, rows: List[dict]) -> List[Evidence]:
        instances = [Evidence(**row) for row in rows]
        self.session.add_all(instances)
        self.session.flush()
        return instances
