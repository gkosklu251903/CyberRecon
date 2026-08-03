from __future__ import annotations

import grp
import json
import os
import platform as platform_module
import pwd
import re
import stat
import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.privilege.confidence_engine import ConfidenceEngine
from core.privilege.indicator_classifier import IndicatorClassifier
from core.privilege.linux_analyzer import LinuxAnalyzer
from core.privilege.permission_analyzer import PermissionAnalyzer, load_privilege_config
from core.privilege.risk_analyzer import RiskAnalyzer
from core.privilege.windows_analyzer import WindowsAnalyzer
from models.attack_surface import WEB_APP, AttackSurface
from models.privilege_indicator import PLATFORM_LINUX, PLATFORM_WINDOWS, PrivilegeIndicator

# Item 24's automatic OS detection from an evidence dict's own shape - Windows evidence is
# the only one that ever carries these keys.
WINDOWS_EVIDENCE_MARKERS = ("scheduled_tasks", "registry", "permissions")
# Common Linux binary directories a safe, read-only local collector scans for SUID/SGID
# bits and capabilities (item 25's live-collection path) - never the whole filesystem.
COMMON_BIN_DIRS = ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin"]
SUBPROCESS_TIMEOUT = 5


def _unique_real_dirs(directories: List[str]) -> List[str]:
    """On merged-/usr systems `/bin` is a symlink to `/usr/bin` - scanning both would
    walk the same physical directory twice and report every SUID binary under two path
    spellings. Resolves each candidate to its real path first and keeps only one entry
    per physical directory."""
    seen: set = set()
    unique: List[str] = []
    for directory in directories:
        if not os.path.isdir(directory):
            continue
        real_directory = os.path.realpath(directory)
        if real_directory in seen:
            continue
        seen.add(real_directory)
        unique.append(directory)
    return unique


def _run(args: List[str], timeout: float = SUBPROCESS_TIMEOUT) -> Optional[str]:
    """Runs a fixed, non-shell command (never user-controlled input, never `shell=True`)
    and returns its stdout, or None on any failure - missing binary, timeout, denied
    permission. Used only for read-only introspection commands (`sudo -n -l`, `getcap`,
    `systemctl show`, ...) that never change system state."""
    try:
        result = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return result.stdout
    except (OSError, subprocess.SubprocessError):
        return None


class PrivilegeEngine:
    """Ders 42's top-level orchestrator: Evidence (a file/directory, item 25, or this
    engine's own safe local collector) -> LinuxAnalyzer/WindowsAnalyzer -> Confidence ->
    Severity -> Risk -> MITRE -> PrivilegeIndicator list. Safety boundary: this class
    never executes, escalates, or persists access on a real system - `collect_local()`
    only ever reads state that was already readable to the current user."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        linux_analyzer: Optional[LinuxAnalyzer] = None,
        windows_analyzer: Optional[WindowsAnalyzer] = None,
        confidence_engine: Optional[ConfidenceEngine] = None,
        classifier: Optional[IndicatorClassifier] = None,
        risk_analyzer: Optional[RiskAnalyzer] = None,
        permission_analyzer: Optional[PermissionAnalyzer] = None,
    ) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.enabled: bool = self.config.get("enabled", True)
        self.permission_analyzer = permission_analyzer or PermissionAnalyzer(self.config)
        self.linux_analyzer = linux_analyzer or LinuxAnalyzer(self.config, self.permission_analyzer)
        self.windows_analyzer = windows_analyzer or WindowsAnalyzer(self.config, self.permission_analyzer)
        self.confidence_engine = confidence_engine or ConfidenceEngine(self.config)
        self.classifier = classifier or IndicatorClassifier(self.config)
        self.risk_analyzer = risk_analyzer or RiskAnalyzer(self.config)
        self.minimum_confidence: float = self.config.get("risk", {}).get("minimum_confidence", 0.60)

    # ------------------------------------------------------------------ analysis

    def detect_platform(self, evidence: Dict[str, Any]) -> str:
        """Item 24's automatic OS detection - Windows-only evidence keys win; a plain
        Linux evidence dict never carries any of them."""
        if any(marker in evidence for marker in WINDOWS_EVIDENCE_MARKERS):
            return PLATFORM_WINDOWS
        return PLATFORM_LINUX

    def analyze(
        self,
        target: str,
        evidence: Dict[str, Any],
        platform: Optional[str] = None,
        attack_surface: Optional[AttackSurface] = None,
    ) -> List[PrivilegeIndicator]:
        if not self.enabled:
            return []

        resolved_platform = (platform or self.detect_platform(evidence)).upper()
        analyzer = self.linux_analyzer if resolved_platform == PLATFORM_LINUX else self.windows_analyzer
        raw_candidates = analyzer.analyze(evidence)

        exposure, criticality = self._surface_context(attack_surface)

        indicators: List[PrivilegeIndicator] = []
        for index, candidate in enumerate(raw_candidates, start=1):
            confidence = self.confidence_engine.score(
                candidate.is_direct_evidence, candidate.matched_known_risk
            )
            if confidence < self.minimum_confidence:
                continue

            confidence_label = self.confidence_engine.label_for(confidence)
            severity = self.classifier.severity_for(candidate.category, confidence_label)
            risk_score, risk_level = self.risk_analyzer.score(severity, confidence, criticality, exposure)

            indicators.append(
                PrivilegeIndicator(
                    id=f"PI-{index:03d}",
                    target=target,
                    platform=resolved_platform,
                    category=candidate.category,
                    title=candidate.title,
                    description=candidate.description,
                    source=f"{resolved_platform.title()}Analyzer",
                    evidence=candidate.evidence,
                    confidence=confidence,
                    confidence_label=confidence_label,
                    severity=severity,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    mitre_techniques=self.risk_analyzer.mitre_for(candidate.category),
                    metadata=candidate.metadata,
                )
            )

        indicators.sort(key=lambda indicator: indicator.risk_score, reverse=True)
        return indicators

    def correlate_risk(
        self, indicators: List[PrivilegeIndicator], attack_surface: Optional[AttackSurface]
    ) -> List[PrivilegeIndicator]:
        """Item 19's Ders 38-40 integration - re-scores already-built indicators against
        a real AttackSurface's exposure/criticality once one becomes available (e.g. the
        same target was also web-scanned), rather than the config-driven defaults
        `analyze()` uses standalone. Returns new PrivilegeIndicator instances rather than
        mutating the ones passed in, so a caller holding the original `indicators` list
        (e.g. to compare against a different AttackSurface) never sees it change out from
        under them."""
        exposure, criticality = self._surface_context(attack_surface)
        rescored: List[PrivilegeIndicator] = []
        for indicator in indicators:
            risk_score, risk_level = self.risk_analyzer.score(
                indicator.severity, indicator.confidence, criticality, exposure
            )
            rescored.append(replace(indicator, risk_score=risk_score, risk_level=risk_level))
        rescored.sort(key=lambda indicator: indicator.risk_score, reverse=True)
        return rescored

    def _surface_context(
        self, attack_surface: Optional[AttackSurface]
    ) -> Tuple[Optional[int], Optional[int]]:
        if attack_surface is None:
            return None, None
        web_app = next((asset for asset in attack_surface.assets if asset.type == WEB_APP), None)
        if web_app is None:
            return None, None
        return web_app.exposure, web_app.criticality

    def summary(self, indicators: List[PrivilegeIndicator]) -> Dict[str, Any]:
        """Item 23's terminal/JSON summary counts."""
        severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for indicator in indicators:
            severity_counts[indicator.severity] = severity_counts.get(indicator.severity, 0) + 1
        overall_risk = indicators[0].risk_level if indicators else "LOW"
        return {"total": len(indicators), "by_severity": severity_counts, "overall_risk": overall_risk}

    # ------------------------------------------------------------------ evidence loading (item 25)

    def load_evidence_file(self, path: Path) -> Dict[str, Any]:
        with Path(path).open("r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}

    def load_evidence_directory(self, path: Path) -> Dict[str, Any]:
        """Item 25's Offline Evidence Mode - merges every `*.json` file in a directory
        (users.json/permissions.json/services.json/scheduled_tasks.json, ...) into one
        evidence dict by a shallow top-level union, so unit tests (and any user-supplied
        evidence bundle) never depend on a live system."""
        merged: Dict[str, Any] = {}
        directory = Path(path)
        for file_path in sorted(directory.glob("*.json")):
            merged.update(self.load_evidence_file(file_path))
        return merged

    # ------------------------------------------------------------------ local collection (best-effort, read-only)

    def collect_local(self, platform: Optional[str] = None) -> Dict[str, Any]:
        """Item 6/25's Collector - gathers evidence about the machine CyberRecon is
        currently running on using only read-only, non-privileged introspection: no
        command here ever changes system state, requests a password interactively, or
        attempts to run something as another user (`sudo -n -l` reports what the user
        *could* run without ever running it)."""
        resolved_platform = (platform or self._local_platform()).upper()
        if resolved_platform == PLATFORM_WINDOWS:
            return self._collect_local_windows()
        return self._collect_local_linux()

    def _local_platform(self) -> str:
        return PLATFORM_WINDOWS if platform_module.system() == "Windows" else PLATFORM_LINUX

    def _collect_local_linux(self) -> Dict[str, Any]:
        current_user = self._current_user_linux()
        groups = self._current_groups_linux()
        return {
            "current_user": current_user,
            "groups": groups,
            "sudo": self._collect_sudo_linux(),
            "suid_files": self._collect_suid_files(),
            "capabilities": self._collect_capabilities(),
            "writable_paths": self._collect_sensitive_paths_linux(),
            "services": self._collect_services_linux(),
            "cron": self._collect_cron_linux(current_user),
        }

    def _current_user_linux(self) -> str:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except (KeyError, OSError):
            return os.environ.get("USER", "unknown")

    def _current_groups_linux(self) -> List[str]:
        try:
            return sorted({grp.getgrgid(gid).gr_name for gid in os.getgroups()})
        except (KeyError, OSError):
            return []

    def _collect_sudo_linux(self) -> Dict[str, Any]:
        output = _run(["sudo", "-n", "-l"]) or ""
        entries = [
            line.strip() for line in output.splitlines() if line.strip().startswith("(") or "NOPASSWD" in line
        ]
        return {"entries": entries, "raw": output}

    def _collect_suid_files(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for directory in _unique_real_dirs(COMMON_BIN_DIRS):
            try:
                entries = list(os.scandir(directory))
            except OSError:
                continue
            for entry in entries:
                info = self._suid_entry(entry)
                if info is not None:
                    results.append(info)
        return results

    def _suid_entry(self, entry: "os.DirEntry") -> Optional[Dict[str, Any]]:
        try:
            if not entry.is_file(follow_symlinks=False):
                return None
            file_stat = entry.stat(follow_symlinks=False)
            if not (file_stat.st_mode & (stat.S_ISUID | stat.S_ISGID)):
                return None
            return {
                "path": entry.path,
                "owner": self._safe_user_name(file_stat.st_uid),
                "group": self._safe_group_name(file_stat.st_gid),
                "mode": oct(file_stat.st_mode & 0o7777),
            }
        except OSError:
            return None

    def _collect_capabilities(self) -> List[Dict[str, Any]]:
        """Parses `getcap -r <dir>` output, e.g. "/usr/bin/ping cap_net_raw=ep" - the
        path is everything before the first space, the capability names are everything
        between that space and the "=" that introduces the eip flags."""
        results: List[Dict[str, Any]] = []
        for directory in _unique_real_dirs(COMMON_BIN_DIRS):
            output = _run(["getcap", "-r", directory])
            if not output:
                continue
            for line in output.splitlines():
                path, _, remainder = line.strip().partition(" ")
                capability_names, _, _flags = remainder.partition("=")
                if not path or not capability_names:
                    continue
                results.append(
                    {
                        "path": path,
                        "capabilities": [cap.strip() for cap in capability_names.split(",") if cap.strip()],
                    }
                )
        return results

    def _collect_sensitive_paths_linux(self) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        for path in self.permission_analyzer.sensitive_paths.get("linux", []):
            info = self._stat_entry(path)
            if info is not None:
                results.append(info)
        return results

    def _collect_services_linux(self) -> List[Dict[str, Any]]:
        output = _run(
            ["systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"]
        )
        if not output:
            return []

        results: List[Dict[str, Any]] = []
        for line in output.splitlines():
            parts = line.split()
            if not parts:
                continue
            name = parts[0]
            show_output = _run(["systemctl", "show", name, "--property=User,FragmentPath"]) or ""
            properties = dict(item.split("=", 1) for item in show_output.splitlines() if "=" in item)
            unit_path = properties.get("FragmentPath") or ""
            info = self._stat_entry(unit_path) if unit_path else None
            if info is None:
                continue
            info.update(
                {
                    "name": name,
                    "user": properties.get("User") or "root",
                    "status": "running",
                    "path": unit_path,
                }
            )
            results.append(info)
        return results

    def _collect_cron_linux(self, current_user: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        results.extend(self._parse_user_crontab(current_user))
        results.extend(self._parse_system_crontab())
        return results

    def _parse_user_crontab(self, current_user: str) -> List[Dict[str, Any]]:
        output = _run(["crontab", "-l"])
        if not output:
            return []
        return [
            entry
            for line in output.splitlines()
            if (entry := self._parse_cron_line(line, default_user=current_user)) is not None
        ]

    def _parse_system_crontab(self) -> List[Dict[str, Any]]:
        if not (os.path.exists("/etc/crontab") and os.access("/etc/crontab", os.R_OK)):
            return []
        try:
            with open("/etc/crontab", "r", encoding="utf-8") as handle:
                lines = handle.readlines()
        except OSError:
            return []
        return [
            entry for line in lines if (entry := self._parse_cron_line(line, has_user_field=True)) is not None
        ]

    def _parse_cron_line(
        self, line: str, default_user: str = "", has_user_field: bool = False
    ) -> Optional[Dict[str, Any]]:
        line = line.strip()
        if not line or line.startswith("#"):
            return None
        parts = line.split(None, 6 if has_user_field else 5)
        minimum_parts = 7 if has_user_field else 6
        if len(parts) < minimum_parts:
            return None

        schedule = " ".join(parts[:5])
        user = parts[5] if has_user_field else default_user
        command = parts[6] if has_user_field else parts[5]
        script_path = command.split()[0]

        entry: Dict[str, Any] = {"schedule": schedule, "user": user, "command": command}
        info = self._stat_entry(script_path)
        if info is not None:
            entry.update(info)
        return entry

    def _stat_entry(self, path: str) -> Optional[Dict[str, Any]]:
        if not path or not os.path.exists(path):
            return None
        try:
            file_stat = os.stat(path)
        except OSError:
            return None
        return {
            "path": path,
            "owner": self._safe_user_name(file_stat.st_uid),
            "group": self._safe_group_name(file_stat.st_gid),
            "mode": oct(file_stat.st_mode & 0o7777),
        }

    def _safe_user_name(self, uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except (KeyError, OSError):
            return str(uid)

    def _safe_group_name(self, gid: int) -> str:
        try:
            return grp.getgrgid(gid).gr_name
        except (KeyError, OSError):
            return str(gid)

    def _collect_local_windows(self) -> Dict[str, Any]:
        """Best-effort only - the evidence-file path (item 25) is the recommended way to
        analyze a Windows target; this exists so `privilege analyze` still returns
        *something* honest (current user, and nothing invented) when actually run on
        Windows without an evidence bundle."""
        current_user = os.environ.get("USERNAME", "unknown")
        groups: List[str] = []
        output = _run(["whoami", "/groups", "/fo", "csv", "/nh"])
        if output:
            for line in output.splitlines():
                fields = [field.strip('"') for field in line.split('","')]
                if fields and fields[0]:
                    groups.append(re.sub(r"^[^\\]+\\", "", fields[0]))

        return {
            "current_user": current_user,
            "groups": groups,
            "services": [],
            "scheduled_tasks": [],
            "permissions": [],
            "registry": [],
        }
