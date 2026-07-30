from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from models.finding_lifecycle import FindingLifecycle


@dataclass
class ReportContext:
    """Ders 37's normalized reporting input - bundles a scan's raw result with the
    historical comparison and finding lifecycles it needs (the same three things every
    `build_report()` caller in core/cli.py and dashboard/routes.py already gathers by
    hand), so the `report` CLI command has one object to build instead of juggling three
    positional arguments."""

    scan_result: Dict[str, Any]
    historical: Optional[Dict[str, Any]] = None
    lifecycles: List[FindingLifecycle] = field(default_factory=list)

    def build(self) -> Dict[str, Any]:
        from reporting.report_generator import build_report

        return build_report(self.scan_result, historical=self.historical, lifecycles=self.lifecycles)
