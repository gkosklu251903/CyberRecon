from __future__ import annotations

from database.repositories.evidence import EvidenceRepository
from database.repositories.plugin import PluginRepository
from database.repositories.report import ReportRepository
from database.repositories.scan import ScanRepository
from database.repositories.target import TargetRepository
from database.repositories.task import TaskRepository
from database.repositories.user import UserRepository
from database.repositories.workflow import WorkflowRepository

__all__ = [
    "EvidenceRepository",
    "PluginRepository",
    "ReportRepository",
    "ScanRepository",
    "TargetRepository",
    "TaskRepository",
    "UserRepository",
    "WorkflowRepository",
]
