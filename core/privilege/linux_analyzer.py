from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.privilege.indicator_classifier import RawIndicatorCandidate
from core.privilege.permission_analyzer import PermissionAnalyzer, load_privilege_config
from core.privilege.scheduled_task_analyzer import ScheduledTaskAnalyzer
from core.privilege.service_analyzer import ServiceAnalyzer
from models.privilege_indicator import CAPABILITY, CONFIGURATION, CRON, FILESYSTEM, GROUP, SERVICE, SUDO, SUID

DEFAULT_HIGH_PRIVILEGE_GROUPS = ["sudo", "wheel", "admin", "docker", "lxd", "disk", "root"]
DEFAULT_SUDO_FULL_ACCESS_PATTERNS = ["(ALL) ALL", "(ALL : ALL) ALL", "NOPASSWD: ALL"]
DEFAULT_SUDO_RISKY_BINARIES = [
    "vim",
    "vi",
    "nano",
    "less",
    "more",
    "find",
    "awk",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "tar",
    "zip",
    "man",
    "git",
    "nmap",
    "docker",
    "systemctl",
    "journalctl",
    "env",
]
DEFAULT_SUID_EXPECTED_BINARIES = [
    "/usr/bin/passwd",
    "/usr/bin/sudo",
    "/usr/bin/su",
    "/usr/bin/mount",
    "/usr/bin/umount",
    "/usr/bin/newgrp",
    "/usr/bin/chsh",
    "/usr/bin/chfn",
    "/usr/bin/gpasswd",
    "/usr/bin/pkexec",
]
DEFAULT_SUID_RISKY_BINARIES = [
    "find",
    "vim",
    "vi",
    "nano",
    "less",
    "more",
    "awk",
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "tar",
    "zip",
    "cp",
    "nmap",
    "env",
]
DEFAULT_RISKY_CAPABILITIES = [
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_sys_ptrace",
    "cap_net_raw",
    "cap_sys_module",
]
DEFAULT_ANALYZERS_ENABLED = {
    "users": True,
    "groups": True,
    "permissions": True,
    "sudo": True,
    "suid": True,
    "capabilities": True,
    "services": True,
    "scheduled_tasks": True,
}


class LinuxAnalyzer:
    """Ders 42 item 6's Linux analysis: Collector (already-normalized evidence, item 6's
    explicit separation) -> this class -> RawIndicatorCandidate list. Never runs a
    command itself and never confirms escalation (item 9's rule) - only flags
    configurations that are *commonly* exploitable, using config/privilege.yaml's curated
    lists so the actual judgment calls live outside Python."""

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
            self.config.get("high_privilege_groups", {}).get("linux", DEFAULT_HIGH_PRIVILEGE_GROUPS)
        )
        sudo_config = self.config.get("sudo", {})
        self.sudo_full_access_patterns: List[str] = sudo_config.get(
            "full_access_patterns", DEFAULT_SUDO_FULL_ACCESS_PATTERNS
        )
        self.sudo_risky_binaries = set(sudo_config.get("risky_binaries", DEFAULT_SUDO_RISKY_BINARIES))

        suid_config = self.config.get("suid", {})
        self.suid_expected_binaries = set(
            suid_config.get("expected_binaries", DEFAULT_SUID_EXPECTED_BINARIES)
        )
        self.suid_risky_binaries = set(suid_config.get("risky_binaries", DEFAULT_SUID_RISKY_BINARIES))

        self.risky_capabilities = {
            capability.lower()
            for capability in self.config.get("risky_capabilities", DEFAULT_RISKY_CAPABILITIES)
        }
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
        if self.analyzers_enabled.get("sudo", True):
            candidates.extend(self._analyze_sudo(current_user, evidence.get("sudo") or {}))
        if self.analyzers_enabled.get("suid", True):
            candidates.extend(self._analyze_suid(evidence.get("suid_files") or []))
        if self.analyzers_enabled.get("capabilities", True):
            candidates.extend(self._analyze_capabilities(evidence.get("capabilities") or []))
        if self.analyzers_enabled.get("permissions", True):
            candidates.extend(
                self._analyze_writable_paths(
                    evidence.get("writable_paths") or [], current_user, current_groups
                )
            )
        if self.analyzers_enabled.get("services", True):
            candidates.extend(
                self._analyze_services(evidence.get("services") or [], current_user, current_groups)
            )
        if self.analyzers_enabled.get("scheduled_tasks", True):
            candidates.extend(self._analyze_cron(evidence.get("cron") or [], current_user, current_groups))

        return candidates

    def _analyze_groups(self, current_user: str, groups: List[str]) -> List[RawIndicatorCandidate]:
        """Item 7's worked example - membership in a high-privilege group is itself the
        evidence, no further permission check needed."""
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

    def _analyze_sudo(self, current_user: str, sudo_info: Dict[str, Any]) -> List[RawIndicatorCandidate]:
        """Item 8 - reads what `sudo -l` already reports the user can run and flags it;
        never invokes sudo to actually run anything."""
        candidates: List[RawIndicatorCandidate] = []
        for entry in sudo_info.get("entries") or []:
            is_full_access = any(pattern in entry for pattern in self.sudo_full_access_patterns)
            matched_binary = next((binary for binary in self.sudo_risky_binaries if binary in entry), None)
            if not is_full_access and not matched_binary:
                continue

            reason = (
                "unrestricted sudo access"
                if is_full_access
                else f"a known privilege-escalation-prone binary ('{matched_binary}')"
            )
            candidates.append(
                RawIndicatorCandidate(
                    category=SUDO,
                    title="Sudo configuration allows privilege escalation",
                    description=f"User '{current_user}' can run {reason} via sudo: {entry}",
                    evidence=[f"Current user: {current_user}", f"Sudo entry: {entry}"],
                    is_direct_evidence=True,
                    matched_known_risk=True,
                    metadata={"entry": entry},
                )
            )
        return candidates

    def _analyze_suid(self, suid_files: List[Dict[str, Any]]) -> List[RawIndicatorCandidate]:
        """Item 9's explicit rule: a SUID bit is reported as a candidate, never as
        confirmed escalation - "SUID found ≠ privilege escalation confirmed"."""
        candidates: List[RawIndicatorCandidate] = []
        for file_info in suid_files:
            path = file_info.get("path", "")
            if not path or path in self.suid_expected_binaries:
                continue

            binary_name = path.rsplit("/", 1)[-1]
            matched_risk = binary_name in self.suid_risky_binaries
            risk_note = (
                f" and is a known privilege-escalation-prone binary ('{binary_name}')" if matched_risk else ""
            )
            candidates.append(
                RawIndicatorCandidate(
                    category=SUID,
                    title=f"Unexpected SUID/SGID binary: {path}",
                    description=(
                        f"'{path}' has the SUID/SGID bit set{risk_note}. A SUID bit alone does not "
                        "confirm privilege escalation is possible."
                    ),
                    evidence=[f"SUID/SGID binary: {path}", f"Owner: {file_info.get('owner', 'unknown')}"],
                    is_direct_evidence=True,
                    matched_known_risk=matched_risk,
                    metadata={"path": path},
                )
            )
        return candidates

    def _analyze_capabilities(self, capability_entries: List[Dict[str, Any]]) -> List[RawIndicatorCandidate]:
        """Item 10 - a binary carrying a capability from the risky list is near-equivalent
        to a SUID root binary for that specific operation."""
        candidates: List[RawIndicatorCandidate] = []
        for entry in capability_entries:
            path = entry.get("path", "")
            capabilities = entry.get("capabilities") or []
            risky = [
                cap
                for cap in capabilities
                if any(risky_cap in cap.lower() for risky_cap in self.risky_capabilities)
            ]
            if not risky:
                continue

            candidates.append(
                RawIndicatorCandidate(
                    category=CAPABILITY,
                    title=f"Binary with elevated capability: {path}",
                    description=(
                        f"'{path}' carries the {', '.join(risky)} capability, which can be "
                        "near-equivalent to full root on this binary."
                    ),
                    evidence=[f"Binary: {path}", f"Capabilities: {', '.join(capabilities)}"],
                    is_direct_evidence=True,
                    matched_known_risk=True,
                    metadata={"path": path, "capabilities": capabilities},
                )
            )
        return candidates

    def _analyze_writable_paths(
        self, writable_paths: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[RawIndicatorCandidate]:
        """Item 11 - combines writability with sensitivity (item 11's explicit rule: a
        plain `/home/user/test.txt` is not the same risk as a writable `/etc/sudoers.d`)."""
        candidates: List[RawIndicatorCandidate] = []
        for raw in writable_paths:
            permission = self.permission_analyzer.normalize_linux(raw, current_user, current_groups)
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
        """Item 12 - a service running as root whose own binary/config the current user
        can modify."""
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
            for candidate in self.service_analyzer.analyze_linux(services, current_user, current_groups)
        ]

    def _analyze_cron(
        self, cron_entries: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[RawIndicatorCandidate]:
        """Item 13 - a root cron job referencing a script the current user can modify."""
        return [
            RawIndicatorCandidate(
                category=CRON,
                title=f"Writable script referenced by elevated cron job: {candidate.task_name}",
                description=(
                    f"A cron job running as '{candidate.context}' references "
                    f"'{candidate.resource.resource}', which is writable by the current user."
                ),
                evidence=[
                    f"Cron job: {candidate.task_name}",
                    f"Runs as: {candidate.context}",
                    f"Writable resource: {candidate.resource.resource}",
                ],
                is_direct_evidence=candidate.resource.is_direct_evidence,
                matched_known_risk=True,
                metadata={"command": candidate.task_name},
            )
            for candidate in self.scheduled_task_analyzer.analyze_cron(
                cron_entries, current_user, current_groups
            )
        ]
