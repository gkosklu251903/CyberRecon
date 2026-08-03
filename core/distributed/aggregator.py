"""Ders 46 item 9 - the Result Aggregator.

    Worker1 \\
    Worker2  } -> Aggregation -> Unified Result
    Worker3 /

Every worker node's finished Task (success or failure) lands here; `aggregate()` folds
them into the one merged result the Coordinator hands back to the caller/CLI/report.
"""

from __future__ import annotations

import threading
from typing import Any, Dict, List

from models.task import STATUS_COMPLETED, STATUS_FAILED, STATUS_TIMEOUT, Task


class ResultAggregator(object):
    def __init__(self) -> None:
        self._results: Dict[str, Task] = {}
        self._lock = threading.Lock()

    def add(self, task: Task) -> None:
        with self._lock:
            self._results[task.id] = task

    def snapshot(self) -> List[Task]:
        with self._lock:
            return list(self._results.values())

    def aggregate(self) -> Dict[str, Any]:
        """Item 9's Unified Result - every completed target's own scan result, keyed by
        target, plus every failed/timed-out target's error, plus overall counts."""
        tasks = self.snapshot()
        completed = [task for task in tasks if task.status == STATUS_COMPLETED]
        failed = [task for task in tasks if task.status in (STATUS_FAILED, STATUS_TIMEOUT)]

        return {
            "total": len(tasks),
            "completed": len(completed),
            "failed": len(failed),
            "results": {task.target: task.result for task in completed},
            "errors": {task.target: task.error for task in failed},
        }
