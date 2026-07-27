from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional

from models.target import Target


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCESS = "success"
    FAILED = "failed"


@dataclass
class Task:
    id: int
    target: Target
    status: TaskStatus = TaskStatus.PENDING
    attempts: int = 0
    duration: Optional[float] = None
    result: Optional[Dict[str, Any]] = field(default=None, repr=False)
    error: Optional[str] = None
