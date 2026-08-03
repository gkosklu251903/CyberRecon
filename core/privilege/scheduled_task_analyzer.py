from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from core.privilege.permission_analyzer import (
    DEFAULT_ELEVATED_CONTEXTS,
    NormalizedPermission,
    PermissionAnalyzer,
    load_privilege_config,
)


@dataclass
class ScheduledTaskIndicatorCandidate:
    """Item 13's Scheduled Task -> Execution Context -> Referenced Resource ->
    Permission -> Potential Risk chain, already resolved down to one candidate."""

    task_name: str
    context: str
    resource: NormalizedPermission


class ScheduledTaskAnalyzer:
    """Ders 42 item 13: cron/systemd timers (Linux) and Scheduled Tasks (Windows) both
    reduce to the same question - does a job that runs as a more privileged user
    reference a script/binary the current user can modify? Shared logic (item 15), the
    raw evidence shape is the only thing that differs per platform."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        permission_analyzer: Optional[PermissionAnalyzer] = None,
    ) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.permission_analyzer = permission_analyzer or PermissionAnalyzer(self.config)
        self.elevated_contexts: Dict[str, List[str]] = self.config.get(
            "elevated_contexts", DEFAULT_ELEVATED_CONTEXTS
        )

    def analyze_cron(
        self, entries: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[ScheduledTaskIndicatorCandidate]:
        elevated = set(self.elevated_contexts.get("linux", DEFAULT_ELEVATED_CONTEXTS["linux"]))
        candidates = []
        for entry in entries:
            context = entry.get("user", "")
            if context not in elevated:
                continue
            permission = self.permission_analyzer.normalize_linux(entry, current_user, current_groups)
            if permission.writable_by_current_user:
                candidates.append(
                    ScheduledTaskIndicatorCandidate(
                        task_name=entry.get("command") or entry.get("path", "cron job"),
                        context=context,
                        resource=permission,
                    )
                )
        return candidates

    def analyze_scheduled_tasks(
        self, tasks: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[ScheduledTaskIndicatorCandidate]:
        elevated = set(self.elevated_contexts.get("windows", DEFAULT_ELEVATED_CONTEXTS["windows"]))
        candidates = []
        for task in tasks:
            context = task.get("run_as", "")
            if context not in elevated:
                continue
            raw = dict(task)
            raw.setdefault("path", task.get("action"))
            permission = self.permission_analyzer.normalize_windows(raw, current_user, current_groups)
            if permission.writable_by_current_user:
                candidates.append(
                    ScheduledTaskIndicatorCandidate(
                        task_name=task.get("name", "scheduled task"), context=context, resource=permission
                    )
                )
        return candidates
