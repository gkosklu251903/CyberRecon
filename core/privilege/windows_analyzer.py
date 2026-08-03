from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.privilege.indicator_classifier import RawIndicatorCandidate
from core.privilege.permission_analyzer import PermissionAnalyzer, load_privilege_config
from core.privilege.scheduled_task_analyzer import ScheduledTaskAnalyzer
from core.privilege.service_analyzer import ServiceAnalyzer
from models.privilege_indicator import CONFIGURATION, FILESYSTEM, GROUP, SCHEDULED_TASK, SERVICE

DEFAULT_HIGH_PRIVILEGE_GROUPS = [
    "Administrators",
    "Remote Desktop Users",
    "Backup Operators",
    "Server Operators",
]

# Item 14's "yalnızca evidence parser" rule for Windows registry - a small, literal list
# of registry keys with a well-documented privilege-escalation meaning when set to a
# specific value. No deeper interpretation happens here; a key not on this list is simply
# not reported, matching item 14's intentionally reduced first-version scope.
RISKY_REGISTRY_KEYS = {
    "hklm\\software\\policies\\microsoft\\windows\\installer\\alwaysinstallelevated": (
        1,
        "AlwaysInstallElevated is enabled machine-wide - any user can install an MSI package as SYSTEM.",
    ),
    "hkcu\\software\\policies\\microsoft\\windows\\installer\\alwaysinstallelevated": (
        1,
        "AlwaysInstallElevated is enabled for the current user, combined with the HKLM policy this allows "
        "installing an MSI package as SYSTEM.",
    ),
}
DEFAULT_ANALYZERS_ENABLED = {
    "users": True,
    "groups": True,
    "permissions": True,
    "services": True,
    "scheduled_tasks": True,
}


class WindowsAnalyzer:
    """Ders 42 item 14's Windows analysis - the same Collector/Analyzer separation and
    RawIndicatorCandidate output as LinuxAnalyzer, just against ACL-shaped evidence
    instead of Unix permission bits."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        permission_analyzer: Optional[PermissionAnalyzer] = None,
        service_analyzer: Optional[ServiceAnalyzer] = None,
        scheduled_task_analyzer: Optional[ScheduledTaskAnalyzer] = None,
    ) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.permission_analyzer = permission_analyzer or PermissionAnalyzer(self.config)
        self.service_analyzer = service_analyzer or ServiceAnalyzer(self.config, self.permission_analyzer)
        self.scheduled_task_analyzer = scheduled_task_analyzer or ScheduledTaskAnalyzer(
            self.config, self.permission_analyzer
        )
        self.high_privilege_groups = set(
            self.config.get("high_privilege_groups", {}).get("windows", DEFAULT_HIGH_PRIVILEGE_GROUPS)
        )
        self.analyzers_enabled: Dict[str, bool] = {
            **DEFAULT_ANALYZERS_ENABLED,
            **self.config.get("analyzers", {}),
        }

    def analyze(self, evidence: Dict[str, Any]) -> List[RawIndicatorCandidate]:
        current_user = evidence.get("current_user", "")
        current_groups = evidence.get("groups") or []
        candidates: List[RawIndicatorCandidate] = []

        if self.analyzers_enabled.get("groups", True):
            candidates.extend(self._analyze_groups(current_user, current_groups))
        if self.analyzers_enabled.get("permissions", True):
            candidates.extend(
                self._analyze_permissions(evidence.get("permissions") or [], current_user, current_groups)
            )
        if self.analyzers_enabled.get("services", True):
            candidates.extend(
                self._analyze_services(evidence.get("services") or [], current_user, current_groups)
            )
        if self.analyzers_enabled.get("scheduled_tasks", True):
            candidates.extend(
                self._analyze_scheduled_tasks(
                    evidence.get("scheduled_tasks") or [], current_user, current_groups
                )
            )
        candidates.extend(self._analyze_registry(evidence.get("registry") or []))

        return candidates

    def _analyze_groups(self, current_user: str, groups: List[str]) -> List[RawIndicatorCandidate]:
        return [
            RawIndicatorCandidate(
                category=GROUP,
                title=f"Member of high-privilege group '{group}'",
                description=(
                    f"User '{current_user}' is a member of the '{group}' group, which commonly "
                    "grants elevated access in default configurations."
                ),
                evidence=[f"Current user: {current_user}", f"Member of group: {group}"],
                is_direct_evidence=True,
                matched_known_risk=True,
                metadata={"group": group},
            )
            for group in groups
            if group in self.high_privilege_groups
        ]

    def _analyze_permissions(
        self, permissions: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[RawIndicatorCandidate]:
        candidates: List[RawIndicatorCandidate] = []
        for raw in permissions:
            permission = self.permission_analyzer.normalize_windows(raw, current_user, current_groups)
            if not permission.writable_by_current_user:
                continue

            category = CONFIGURATION if permission.sensitive else FILESYSTEM
            sensitive_note = "sensitive " if permission.sensitive else ""
            candidates.append(
                RawIndicatorCandidate(
                    category=category,
                    title=f"Writable {sensitive_note}resource: {permission.resource}",
                    description=f"'{permission.resource}' (owner: {permission.owner}) is writable by the current user.",
                    evidence=[
                        f"Resource: {permission.resource}",
                        f"Owner: {permission.owner}",
                        "Writable by current user: True",
                    ],
                    is_direct_evidence=permission.is_direct_evidence,
                    matched_known_risk=permission.sensitive,
                    metadata={"resource": permission.resource},
                )
            )
        return candidates

    def _analyze_services(
        self, services: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[RawIndicatorCandidate]:
        return [
            RawIndicatorCandidate(
                category=SERVICE,
                title=f"Writable resource for elevated service: {candidate.service_name}",
                description=(
                    f"Service '{candidate.service_name}' runs as '{candidate.context}' and its "
                    f"resource '{candidate.resource.resource}' is writable by the current user."
                ),
                evidence=[
                    f"Service: {candidate.service_name}",
                    f"Runs as: {candidate.context}",
                    f"Writable resource: {candidate.resource.resource}",
                ],
                is_direct_evidence=candidate.resource.is_direct_evidence,
                matched_known_risk=True,
                metadata={"service": candidate.service_name},
            )
            for candidate in self.service_analyzer.analyze_windows(services, current_user, current_groups)
        ]

    def _analyze_scheduled_tasks(
        self, tasks: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[RawIndicatorCandidate]:
        return [
            RawIndicatorCandidate(
                category=SCHEDULED_TASK,
                title=f"Writable action referenced by elevated scheduled task: {candidate.task_name}",
                description=(
                    f"Scheduled task '{candidate.task_name}' runs as '{candidate.context}' and its "
                    f"action '{candidate.resource.resource}' is writable by the current user."
                ),
                evidence=[
                    f"Scheduled task: {candidate.task_name}",
                    f"Runs as: {candidate.context}",
                    f"Writable resource: {candidate.resource.resource}",
                ],
                is_direct_evidence=candidate.resource.is_direct_evidence,
                matched_known_risk=True,
                metadata={"task": candidate.task_name},
            )
            for candidate in self.scheduled_task_analyzer.analyze_scheduled_tasks(
                tasks, current_user, current_groups
            )
        ]

    def _analyze_registry(self, registry_entries: List[Dict[str, Any]]) -> List[RawIndicatorCandidate]:
        """Item 14 - a literal, evidence-parser-only pass: a key/value pair matching a
        known risky combination is flagged, nothing more is inferred about the system."""
        candidates: List[RawIndicatorCandidate] = []
        for entry in registry_entries:
            key = str(entry.get("key", ""))
            risky = RISKY_REGISTRY_KEYS.get(key.lower())
            if risky is None:
                continue
            expected_value, description = risky
            if entry.get("value") != expected_value:
                continue

            candidates.append(
                RawIndicatorCandidate(
                    category=CONFIGURATION,
                    title=f"Risky registry configuration: {key}",
                    description=description,
                    evidence=[f"Registry key: {key}", f"Value: {entry.get('value')}"],
                    is_direct_evidence=True,
                    matched_known_risk=True,
                    metadata={"key": key},
                )
            )
        return candidates
