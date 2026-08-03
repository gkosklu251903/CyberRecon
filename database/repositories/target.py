from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from database.models.target import Target
from database.repositories.base import BaseRepository


class TargetRepository(BaseRepository[Target]):
    model = Target

    def get_by_host(self, host: str) -> Optional[Target]:
        stmt = select(Target).where(Target.host == host)
        return self.session.scalars(stmt).first()

    def get_or_create(self, host: str, type_: str) -> Target:
        existing = self.get_by_host(host)
        if existing is not None:
            return existing
        return self.create(host=host, type=type_)
