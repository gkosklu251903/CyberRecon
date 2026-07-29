from __future__ import annotations

import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.history.finding_comparator import FindingComparator, fingerprint
from core.history.snapshot_manager import SnapshotManager, utc_now_iso
from core.history.trend_analyzer import TrendAnalyzer
from models.finding_lifecycle import FindingLifecycle
from models.scan_snapshot import ScanSnapshot


def _generate_scan_id() -> str:
    return f"{datetime.now(timezone.utc):%Y%m%d%H%M%S}-{uuid.uuid4().hex[:6]}"


class HistoryManager:
    """Ders 32's facade: record a scan, then ask how it compares to the target's
    history. Wires SnapshotManager (storage), FindingComparator (new/resolved/
    persistent + lifecycle), and TrendAnalyzer (risk delta/direction) together; nothing
    else in the codebase needs to know those three exist separately."""

    def __init__(self, history_dir: Optional[Path] = None) -> None:
        self.snapshots = SnapshotManager(history_dir)
        self.comparator = FindingComparator(history_dir)
        self.trends = TrendAnalyzer(history_dir)

    def record(
        self,
        target: str,
        scan_result: Dict[str, Any],
        scan_id: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> ScanSnapshot:
        """Persists a ScanSnapshot for this scan and advances the target's finding
        lifecycles + risk trend cache by one scan (Ders 32 items 1/6/7/8/9). `scan_id`
        defaults to a generated one so single-target callers (which have no
        ScanOrchestrator-issued job id) don't need to invent one themselves."""
        scan_id = scan_id or _generate_scan_id()
        timestamp = timestamp or utc_now_iso()

        priority_findings = (scan_result.get("decision_engine", {}) or {}).get("priority_findings", [])
        current_findings = [
            {
                "fingerprint": fingerprint(finding),
                "title": finding.get("title"),
                "category": finding.get("category"),
                "severity": finding.get("severity"),
                "score": (finding.get("risk") or {}).get("score"),
            }
            for finding in priority_findings
        ]

        snapshot = self.snapshots.build_snapshot(scan_id, target, scan_result, current_findings, timestamp)
        self.snapshots.save(snapshot)
        self.comparator.update_lifecycles(target, current_findings, scan_id, timestamp)

        history = [s.risk_score for s in self.snapshots.load_all(target)]
        self.trends.analyze(target, history)

        return snapshot

    def get_history(self, target: str) -> List[ScanSnapshot]:
        return self.snapshots.load_all(target)

    def get_lifecycles(self, target: str) -> List[FindingLifecycle]:
        return self.comparator.get_lifecycles(target)

    def compare(self, target: str) -> Dict[str, Any]:
        """Previous-vs-current comparison for a target (Ders 32 items 3/4/5/8/9/15).
        Honestly reports `available: False` rather than fabricating a trend when there's
        fewer than two scans to compare."""
        snapshots = self.snapshots.load_all(target)
        if len(snapshots) < 2:
            return {
                "available": False,
                "target": target,
                "reason": "Not enough scan history for this target yet (need at least 2 scans).",
                "scans_recorded": len(snapshots),
            }

        previous, current = snapshots[-2], snapshots[-1]
        finding_comparison = self.comparator.compare(previous.findings, current.findings)
        risk_trend = self.trends.analyze(target, [snapshot.risk_score for snapshot in snapshots])

        return {
            "available": True,
            "target": target,
            "previous_scan": {
                "scan_id": previous.scan_id,
                "timestamp": previous.timestamp,
                "risk_score": previous.risk_score,
                "risk_priority": previous.risk_priority,
                "severity_counts": previous.severity_counts,
            },
            "current_scan": {
                "scan_id": current.scan_id,
                "timestamp": current.timestamp,
                "risk_score": current.risk_score,
                "risk_priority": current.risk_priority,
                "severity_counts": current.severity_counts,
            },
            "risk_trend": risk_trend.to_dict(),
            "severity_delta": finding_comparison["severity_delta"],
            "new_findings": finding_comparison["new_findings"],
            "resolved_findings": finding_comparison["resolved_findings"],
            "persistent_findings": finding_comparison["persistent_findings"],
            "new_findings_count": len(finding_comparison["new_findings"]),
            "resolved_findings_count": len(finding_comparison["resolved_findings"]),
            "persistent_findings_count": len(finding_comparison["persistent_findings"]),
        }
