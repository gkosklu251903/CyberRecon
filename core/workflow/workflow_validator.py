"""Ders 44 item 10 - the Workflow Validator.

Runs before a single scan step starts: Python version, config files, output directory
permissions, and required third-party dependencies. Anything it finds is reported back
to the caller (CLI/manager) so the user is told exactly what's missing rather than
hitting a stack trace three steps into a run.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

SEVERITY_ERROR = "ERROR"
SEVERITY_WARNING = "WARNING"

REPO_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_MIN_PYTHON = (3, 9)

# Item 10's "Config Files" check - the YAML files every step this workflow runs actually
# reads through a `load_*_config()` loader. Missing ones degrade gracefully (every loader
# already falls back to `{}`), so a missing file is a WARNING, not a hard ERROR.
DEFAULT_CONFIG_FILES = (
    "config/workflow.yaml",
    "config/scan.yaml",
    "config/vulnerability.yaml",
    "config/secrets.yaml",
    "config/privilege.yaml",
    "config/decision.yaml",
)

# Item 10's "Dependencies" check - third-party packages the workflow's own steps import.
DEFAULT_DEPENDENCIES = ("yaml", "typer", "rich", "jinja2", "reportlab")


@dataclass
class ValidationIssue(object):
    check: str
    message: str
    severity: str = SEVERITY_ERROR

    def to_dict(self) -> Dict[str, Any]:
        return {"check": self.check, "message": self.message, "severity": self.severity}


class WorkflowValidator(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None, repo_root: Optional[Path] = None) -> None:
        self.config = config or {}
        self.repo_root = repo_root or REPO_ROOT

    def validate(self, output_dir: Path) -> List[ValidationIssue]:
        issues: List[ValidationIssue] = []
        issues.extend(self._check_python_version())
        issues.extend(self._check_config_files())
        issues.extend(self._check_output_directory(output_dir))
        issues.extend(self._check_dependencies())
        return issues

    @staticmethod
    def has_errors(issues: List[ValidationIssue]) -> bool:
        return any(issue.severity == SEVERITY_ERROR for issue in issues)

    def _check_python_version(self) -> List[ValidationIssue]:
        minimum = tuple(self.config.get("validation", {}).get("min_python", DEFAULT_MIN_PYTHON))
        if sys.version_info[:2] < minimum:
            return [
                ValidationIssue(
                    check="python_version",
                    message=f"Python {'.'.join(map(str, minimum))}+ required, found {sys.version.split()[0]}.",
                    severity=SEVERITY_ERROR,
                )
            ]
        return []

    def _check_config_files(self) -> List[ValidationIssue]:
        configured = self.config.get("validation", {}).get("config_files", DEFAULT_CONFIG_FILES)
        issues = []
        for relative_path in configured:
            if not (self.repo_root / relative_path).exists():
                issues.append(
                    ValidationIssue(
                        check="config_files",
                        message=f"Missing config file: {relative_path} (defaults will be used).",
                        severity=SEVERITY_WARNING,
                    )
                )
        return issues

    def _check_output_directory(self, output_dir: Path) -> List[ValidationIssue]:
        try:
            output_dir.mkdir(parents=True, exist_ok=True)
            probe = output_dir / ".cyberrecon_write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except OSError as error:
            return [
                ValidationIssue(
                    check="output_directory",
                    message=f"Cannot write to output directory {output_dir}: {error}.",
                    severity=SEVERITY_ERROR,
                )
            ]
        return []

    def _check_dependencies(self) -> List[ValidationIssue]:
        configured = self.config.get("validation", {}).get("dependencies", DEFAULT_DEPENDENCIES)
        issues = []
        for module_name in configured:
            if importlib.util.find_spec(module_name) is None:
                issues.append(
                    ValidationIssue(
                        check="dependencies",
                        message=f"Missing required dependency: {module_name}.",
                        severity=SEVERITY_ERROR,
                    )
                )
        return issues
