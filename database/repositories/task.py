from __future__ import annotations

from database.models.task import Task
from database.repositories.base import BaseRepository


class TaskRepository(BaseRepository[Task]):
    model = Task
