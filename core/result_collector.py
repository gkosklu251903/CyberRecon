from __future__ import annotations

from typing import Any, Dict, List

from models.task import Task, TaskStatus

RISK_LEVELS = ("Critical", "High", "Medium", "Low")


class ResultCollector:
    """Aggregates per-target Task results into a single multi-target report."""

    def collect(self, tasks: List[Task]) -> Dict[str, Any]:
        targets: List[Dict[str, Any]] = []
        risk_counts = {level: 0 for level in RISK_LEVELS}
        successful = 0
        failed = 0

        for task in tasks:
            if task.status == TaskStatus.SUCCESS and task.result:
                successful += 1
                decision = task.result.get("decision_report", {})
                risk_level = decision.get("risk_level", "Unknown")
                if risk_level in risk_counts:
                    risk_counts[risk_level] += 1
                targets.append(
                    {
                        "host": task.target.host,
                        "target": task.target.raw,
                        "status": "success",
                        "risk": risk_level,
                        "total_risk_score": decision.get("total_risk_score", 0),
                        "attempts": task.attempts,
                        "duration": task.duration,
                    }
                )
            else:
                failed += 1
                targets.append(
                    {
                        "host": task.target.host,
                        "target": task.target.raw,
                        "status": "failed",
                        "error": task.error,
                        "attempts": task.attempts,
                        "duration": task.duration,
                    }
                )

        return {
            "targets": targets,
            "summary": {
                "targets_scanned": len(tasks),
                "successful": successful,
                "failed": failed,
                "risk_counts": risk_counts,
            },
        }
