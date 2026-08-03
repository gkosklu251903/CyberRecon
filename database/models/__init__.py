"""Item 4's tables - imported here so `database.session.init_db()` and
`database/migrations/env.py`'s autogenerate both see every model on `Base.metadata`
just by importing this one module.
"""

from __future__ import annotations

from database.models.evidence import Evidence
from database.models.plugin import Plugin
from database.models.report import Report
from database.models.scan import Scan
from database.models.target import Target
from database.models.task import Task
from database.models.user import User
from database.models.workflow import Workflow

__all__ = [
    "Evidence",
    "Plugin",
    "Report",
    "Scan",
    "Target",
    "Task",
    "User",
    "Workflow",
]
