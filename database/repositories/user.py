from __future__ import annotations

from typing import Optional

from sqlalchemy import select

from database.models.user import User
from database.repositories.base import BaseRepository


class UserRepository(BaseRepository[User]):
    model = User

    def get_by_username(self, username: str) -> Optional[User]:
        stmt = select(User).where(User.username == username)
        return self.session.scalars(stmt).first()

    def upsert(self, username: str, *, role: str, password_hash: str) -> User:
        existing = self.get_by_username(username)
        if existing is not None:
            existing.role = role
            existing.password_hash = password_hash
            self.session.flush()
            return existing
        return self.create(username=username, role=role, password_hash=password_hash)
