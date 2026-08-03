from __future__ import annotations

from typing import List, Optional

from sqlalchemy import select

from database.models.report import Report
from database.repositories.base import BaseRepository


class ReportRepository(BaseRepository[Report]):
    model = Report

    def list_by_scan(self, scan_id: str) -> List[Report]:
        stmt = select(Report).where(Report.scan_id == scan_id).order_by(Report.format)
        return list(self.session.scalars(stmt).all())

    def get_by_scan_and_format(self, scan_id: str, fmt: str) -> Optional[Report]:
        stmt = select(Report).where(Report.scan_id == scan_id, Report.format == fmt)
        return self.session.scalars(stmt).first()

    def upsert(self, scan_id: str, fmt: str, path: str) -> Report:
        existing = self.get_by_scan_and_format(scan_id, fmt)
        if existing is not None:
            existing.path = path
            self.session.flush()
            return existing
        return self.create(scan_id=scan_id, format=fmt, path=path)
