from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from core.history.snapshot_manager import DEFAULT_HISTORY_DIR, JsonFileStore, utc_now_iso
from models.finding_lifecycle import (
    STATUS_ACTIVE,
    STATUS_NEW,
    STATUS_PERSISTENT,
    STATUS_RESOLVED,
    FindingLifecycle,
)

FINDINGS_FILE = "findings.json"

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Info")


def fingerprint(finding: Dict[str, Any]) -> str:
    """A finding's stable identity across scans of the same target (Ders 32 items 4/5/6):
    the same analyzer emitting the same title in the same category is treated as "the
    same finding" recurring, not a new one each time."""
    category = finding.get("category") or "Unknown"
    title = finding.get("title") or "Untitled"
    return f"{category}::{title}"


class FindingComparator:
    """Compares two scans' findings for a target (Ders 32 item 3/4/5) and maintains each
    finding's lifecycle across every scan seen so far (items 6/7)."""

    def __init__(self, history_dir: Optional[Path] = None) -> None:
        self.history_dir = history_dir or DEFAULT_HISTORY_DIR
        self.store = JsonFileStore(self.history_dir / FINDINGS_FILE)

    def compare(
        self, previous_findings: List[Dict[str, Any]], current_findings: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        previous_by_fp = {fingerprint(finding): finding for finding in previous_findings}
        current_by_fp = {fingerprint(finding): finding for finding in current_findings}

        new_fps = set(current_by_fp) - set(previous_by_fp)
        resolved_fps = set(previous_by_fp) - set(current_by_fp)
        persistent_fps = set(previous_by_fp) & set(current_by_fp)

        severity_delta = self._severity_delta(previous_findings, current_findings)

        return {
            "new_findings": [current_by_fp[fp] for fp in new_fps],
            "resolved_findings": [previous_by_fp[fp] for fp in resolved_fps],
            "persistent_findings": [current_by_fp[fp] for fp in persistent_fps],
            "severity_delta": severity_delta,
        }

    def _severity_delta(
        self, previous_findings: List[Dict[str, Any]], current_findings: List[Dict[str, Any]]
    ) -> Dict[str, int]:
        previous_counts = self._count_by_severity(previous_findings)
        current_counts = self._count_by_severity(current_findings)
        return {level: current_counts[level] - previous_counts[level] for level in SEVERITY_LEVELS}

    def _count_by_severity(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {level: 0 for level in SEVERITY_LEVELS}
        for finding in findings:
            severity = finding.get("severity")
            if severity in counts:
                counts[severity] += 1
        return counts

    def update_lifecycles(
        self,
        target: str,
        current_findings: List[Dict[str, Any]],
        scan_id: str,
        timestamp: Optional[str] = None,
    ) -> List[FindingLifecycle]:
        """Advances every tracked finding's lifecycle for one more scan (Ders 32 items 6/
        7): present findings move NEW -> ACTIVE -> PERSISTENT as `occurrences` grows;
        anything previously tracked but missing from this scan becomes RESOLVED."""
        timestamp = timestamp or utc_now_iso()
        all_lifecycles = [FindingLifecycle.from_dict(entry) for entry in self.store.read_all()]
        others = [lifecycle for lifecycle in all_lifecycles if lifecycle.target != target]
        existing_by_fp = {
            lifecycle.fingerprint: lifecycle for lifecycle in all_lifecycles if lifecycle.target == target
        }

        current_fps = {fingerprint(finding): finding for finding in current_findings}

        updated: List[FindingLifecycle] = []
        for fp, finding in current_fps.items():
            lifecycle = existing_by_fp.get(fp)
            if lifecycle is None:
                lifecycle = FindingLifecycle(
                    fingerprint=fp,
                    target=target,
                    title=finding.get("title", ""),
                    category=finding.get("category", ""),
                    severity=finding.get("severity", ""),
                    first_seen=timestamp,
                    last_seen=timestamp,
                    status=STATUS_NEW,
                    occurrences=1,
                    scan_ids=[scan_id],
                )
            else:
                lifecycle.severity = finding.get("severity", lifecycle.severity)
                lifecycle.last_seen = timestamp
                lifecycle.occurrences += 1
                lifecycle.scan_ids.append(scan_id)
                lifecycle.status = self._status_for_occurrence(lifecycle.occurrences)
            updated.append(lifecycle)

        for fp, lifecycle in existing_by_fp.items():
            if fp not in current_fps:
                lifecycle.status = STATUS_RESOLVED
                updated.append(lifecycle)

        self.store.write_all([lifecycle.to_dict() for lifecycle in others + updated])
        return updated

    def get_lifecycles(self, target: str) -> List[FindingLifecycle]:
        return [
            FindingLifecycle.from_dict(entry)
            for entry in self.store.read_all()
            if entry.get("target") == target
        ]

    @staticmethod
    def _status_for_occurrence(occurrences: int) -> str:
        if occurrences <= 1:
            return STATUS_NEW
        if occurrences == 2:
            return STATUS_ACTIVE
        return STATUS_PERSISTENT
