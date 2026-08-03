from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from database.models.plugin import Plugin
from database.repositories.base import BaseRepository


class PluginRepository(BaseRepository[Plugin]):
    model = Plugin

    def get_by_name(self, name: str) -> Optional[Plugin]:
        stmt = select(Plugin).where(Plugin.name == name)
        return self.session.scalars(stmt).first()

    def upsert(self, name: str, *, version: str, category: Optional[str], enabled: bool) -> Plugin:
        existing = self.get_by_name(name)
        if existing is not None:
            existing.version = version
            existing.category = category
            existing.enabled = enabled
            self.session.flush()
            return existing
        return self.create(name=name, version=version, category=category, enabled=enabled)
