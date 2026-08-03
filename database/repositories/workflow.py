from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from database.models.workflow import Workflow
from database.repositories.base import BaseRepository


class WorkflowRepository(BaseRepository[Workflow]):
    model = Workflow

    def get_latest_for_target(self, target: str) -> Optional[Workflow]:
        stmt = (
            select(Workflow)
            .where(Workflow.target == target)
            .order_by(Workflow.created_at.desc())
            .limit(1)
        )
        return self.session.scalars(stmt).first()
