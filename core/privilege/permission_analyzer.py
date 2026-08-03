from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from models.privilege_indicator import PLATFORM_LINUX, PLATFORM_WINDOWS

PRIVILEGE_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "privilege.yaml"

DEFAULT_SENSITIVE_PATHS = {
    "linux": ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/cron.d", "/etc/systemd/system", "/root"],
    "windows": ["C:\\Windows\\System32", "C:\\Program Files"],
}
DEFAULT_ELEVATED_CONTEXTS = {
    "linux": ["root"],
    "windows": ["SYSTEM", "LocalSystem", "NT AUTHORITY\\SYSTEM", "Administrator", "Administrators"],
}
WRITE_RIGHTS_KEYWORDS = ("write", "modify", "fullcontrol")


def load_privilege_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/privilege.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults - same resilience
    philosophy as core/secrets/secret_masker.load_secrets_config."""
    resolved_path = path or PRIVILEGE_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@dataclass
class NormalizedPermission:
    """Item 16's Normalized Evidence - Linux's `-rwxr-xr-x` and Windows' ACL entries both
    collapse into this one shape before anything downstream computes risk from them, so
    core/privilege/risk_analyzer.py never needs to know which platform an indicator came
    from."""

    resource: str
    owner: str
    platform: str
    writable_by_current_user: bool
    elevated_context: bool = False
    sensitive: bool = False
    is_direct_evidence: bool = True
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "resource": self.resource,
            "owner": self.owner,
            "platform": self.platform,
            "writable_by_current_user": self.writable_by_current_user,
            "elevated_context": self.elevated_context,
            "sensitive": self.sensitive,
            "is_direct_evidence": self.is_direct_evidence,
        }


class PermissionAnalyzer:
    """Ders 42 item 15 - the shared engine both LinuxAnalyzer and WindowsAnalyzer route
    their raw permission evidence through (item 11's "Resource -> Owner -> Group ->
    Permissions -> Risk" flow), so the writable/sensitive/elevated-context logic exists
    exactly once regardless of platform."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.sensitive_paths: Dict[str, List[str]] = self.config.get(
            "sensitive_paths", DEFAULT_SENSITIVE_PATHS
        )
        self.elevated_contexts: Dict[str, List[str]] = self.config.get(
            "elevated_contexts", DEFAULT_ELEVATED_CONTEXTS
        )

    def normalize_linux(
        self, raw: Dict[str, Any], current_user: str, current_groups: List[str]
    ) -> NormalizedPermission:
        path = raw.get("path") or raw.get("resource", "")
        owner = raw.get("owner", "")
        group = raw.get("group", "")
        mode = raw.get("mode")

        if "writable_by_current_user" in raw:
            writable, is_direct = bool(raw["writable_by_current_user"]), True
        elif mode is not None:
            writable, is_direct = self._linux_writable(mode, owner, group, current_user, current_groups), True
        else:
            writable, is_direct = False, False

        return NormalizedPermission(
            resource=path,
            owner=owner,
            platform=PLATFORM_LINUX,
            writable_by_current_user=writable,
            elevated_context=owner in self.elevated_contexts.get("linux", DEFAULT_ELEVATED_CONTEXTS["linux"]),
            sensitive=self._is_sensitive(path, "linux"),
            is_direct_evidence=is_direct,
            raw=raw,
        )

    def _linux_writable(
        self, mode: Any, owner: str, group: str, current_user: str, current_groups: List[str]
    ) -> bool:
        try:
            mode_bits = int(str(mode), 8)
        except (TypeError, ValueError):
            return False

        if mode_bits & 0o002:  # world-writable
            return True
        if mode_bits & 0o020 and group and group in (current_groups or []):
            return True
        if mode_bits & 0o200 and owner == current_user:
            return True
        return False

    def normalize_windows(
        self, raw: Dict[str, Any], current_user: str, current_groups: List[str]
    ) -> NormalizedPermission:
        path = raw.get("path") or raw.get("resource", "")
        owner = raw.get("owner", "")
        acl = raw.get("acl") or []

        if "writable_by_current_user" in raw:
            writable, is_direct = bool(raw["writable_by_current_user"]), True
        elif acl:
            writable, is_direct = self._windows_writable(acl, current_user, current_groups), True
        else:
            writable, is_direct = False, False

        return NormalizedPermission(
            resource=path,
            owner=owner,
            platform=PLATFORM_WINDOWS,
            writable_by_current_user=writable,
            elevated_context=owner
            in self.elevated_contexts.get("windows", DEFAULT_ELEVATED_CONTEXTS["windows"]),
            sensitive=self._is_sensitive(path, "windows"),
            is_direct_evidence=is_direct,
            raw=raw,
        )

    def _windows_writable(
        self, acl: List[Dict[str, Any]], current_user: str, current_groups: List[str]
    ) -> bool:
        identities = {current_user, "Everyone", *(current_groups or [])}
        for entry in acl:
            identity = entry.get("identity", "")
            rights = str(entry.get("rights", "")).lower()
            if identity in identities and any(keyword in rights for keyword in WRITE_RIGHTS_KEYWORDS):
                return True
        return False

    def _is_sensitive(self, path: str, platform_key: str) -> bool:
        if not path:
            return False
        normalized_path = path.replace("\\", "/").lower()
        return any(
            normalized_path.startswith(candidate.replace("\\", "/").lower())
            for candidate in self.sensitive_paths.get(platform_key, [])
        )
