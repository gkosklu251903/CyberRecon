"""Item 11's Repository Pattern - the create()/get_by_id()/list()/update()/delete()
shape every per-table repository in this package shares.

Deliberately thin: a repository only ever talks in ORM model instances plus this
session's own unit of work - it never calls `session.commit()`. That's
database/session.py's `session_scope()`/`get_db()`'s job, so a service composing
several repository calls in one function still gets one atomic transaction (item 12's
whole reason to have a Service layer on top of this one).
"""

from __future__ import annotations

from typing import Any, Generic, List, Optional, Type, TypeVar

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.base import Base

ModelT = TypeVar("ModelT", bound=Base)


class BaseRepository(Generic[ModelT]):
    model: Type[ModelT]

    def __init__(self, session: Session) -> None:
        self.session = session

    def create(self, **fields: Any) -> ModelT:
        instance = self.model(**fields)
        self.session.add(instance)
        self.session.flush()
        return instance

    def get_by_id(self, id_: str) -> Optional[ModelT]:
        return self.session.get(self.model, id_)

    def list(self, *, limit: Optional[int] = None, offset: int = 0, order_by: Any = None) -> List[ModelT]:
        stmt = select(self.model)
        if order_by is not None:
            stmt = stmt.order_by(order_by)
        if offset:
            stmt = stmt.offset(offset)
        if limit is not None:
            stmt = stmt.limit(limit)
        return list(self.session.scalars(stmt).all())

    def update(self, id_: str, **fields: Any) -> Optional[ModelT]:
        instance = self.get_by_id(id_)
        if instance is None:
            return None
        for key, value in fields.items():
            setattr(instance, key, value)
        self.session.flush()
        return instance

    def delete(self, id_: str) -> bool:
        instance = self.get_by_id(id_)
        if instance is None:
            return False
        self.session.delete(instance)
        self.session.flush()
        return True
