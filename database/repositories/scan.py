from __future__ import annotations

from typing import List, Optional

from sqlalchemy import or_, select

from database.models.scan import Scan
from database.repositories.base import BaseRepository


class ScanRepository(BaseRepository[Scan]):
    model = Scan

    def search(self, query: Optional[str] = None, limit: int = 500) -> List[Scan]:
        stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
        if query:
            like = f"%{query}%"
            stmt = stmt.where(or_(Scan.target.ilike(like), Scan.risk_level.ilike(like)))
        return list(self.session.scalars(stmt).all())

    def list_by_target(self, target_id: str) -> List[Scan]:
        stmt = select(Scan).where(Scan.target_id == target_id).order_by(Scan.created_at.desc())
        return list(self.session.scalars(stmt).all())

    def list_completed(self, limit: int = 500) -> List[Scan]:
        from database.models.scan import STATUS_COMPLETED

        stmt = (
            select(Scan)
            .where(Scan.status == STATUS_COMPLETED)
            .order_by(Scan.completed_at.desc())
            .limit(limit)
        )
        return list(self.session.scalars(stmt).all())
