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
class ServiceIndicatorCandidate:
    """A service running in an elevated context whose own binary/config is writable by
    the current, lower-privileged user - item 12's "Potential Service Privilege
    Indicator"."""

    service_name: str
    context: str
    resource: NormalizedPermission


class ServiceAnalyzer:
    """Ders 42 item 12: Service -> Configuration -> Writable Resource -> Potential
    Privilege Escalation. Shared across Linux/Windows (item 15) - only the elevated-user
    vocabulary (`root` vs `LocalSystem`/`SYSTEM`) and how PermissionAnalyzer normalizes
    the resource differ."""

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

    def analyze_linux(
        self, services: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[ServiceIndicatorCandidate]:
        elevated = set(self.elevated_contexts.get("linux", DEFAULT_ELEVATED_CONTEXTS["linux"]))
        candidates = []
        for service in services:
            context = service.get("user", "")
            if context not in elevated:
                continue
            permission = self.permission_analyzer.normalize_linux(service, current_user, current_groups)
            if permission.writable_by_current_user:
                candidates.append(
                    ServiceIndicatorCandidate(
                        service_name=service.get("name", "unknown service"),
                        context=context,
                        resource=permission,
                    )
                )
        return candidates

    def analyze_windows(
        self, services: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> List[ServiceIndicatorCandidate]:
        elevated = set(self.elevated_contexts.get("windows", DEFAULT_ELEVATED_CONTEXTS["windows"]))
        candidates = []
        for service in services:
            context = service.get("user", "")
            if context not in elevated:
                continue
            permission = self.permission_analyzer.normalize_windows(service, current_user, current_groups)
            if permission.writable_by_current_user:
                candidates.append(
                    ServiceIndicatorCandidate(
                        service_name=service.get("name", "unknown service"),
                        context=context,
                        resource=permission,
                    )
                )
        return candidates
