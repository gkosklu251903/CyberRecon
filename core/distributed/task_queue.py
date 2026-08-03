"""Ders 46 item 6 - the Task Queue.

    Pending Queue -> Running Queue -> Completed Queue -> Failed Queue

An in-memory, thread-safe implementation for now (item 6's own note: "İleride Redis
veya RabbitMQ desteği eklenebilir" - a future backend just needs to satisfy this same
enqueue/dequeue_next/mark_*/snapshot shape).
"""

from __future__ import annotations

import threading
from typing import Dict, List, Optional

from models.task import PRIORITY_RANK, STATUS_PENDING, Task


class TaskQueue(object):
    def __init__(self) -> None:
        self._pending: List[Task] = []
        self._running: Dict[str, Task] = {}
        self._completed: Dict[str, Task] = {}
        self._failed: Dict[str, Task] = {}
        self._all: Dict[str, Task] = {}
        self._lock = threading.Lock()

    def enqueue(self, task: Task) -> None:
        with self._lock:
            task.status = STATUS_PENDING
            self._pending.append(task)
            self._all[task.id] = task

    def dequeue_next(self) -> Optional[Task]:
        """Highest priority first (item 7), FIFO among equal priorities - never mutates
        the task's status itself, that's the caller's job once it knows which worker
        it's going to (Dispatcher.dispatch)."""
        with self._lock:
            if not self._pending:
                return None
            best_index = max(
                range(len(self._pending)),
                key=lambda index: PRIORITY_RANK.get(self._pending[index].priority, 0),
            )
            return self._pending.pop(best_index)

    def requeue(self, task: Task) -> None:
        """Item 11's "Retry -> Different Worker" - a failed/timed-out task goes back to
        Pending instead of Failed."""
        with self._lock:
            self._running.pop(task.id, None)
            task.status = STATUS_PENDING
            self._pending.append(task)

    def mark_running(self, task: Task) -> None:
        """Relocates `task` into the Running bucket - the caller (Dispatcher/WorkerNode)
        already updated `task.status` itself (ASSIGNED/RUNNING); this method only tracks
        queue membership, it's never the source of truth for the task's own status."""
        with self._lock:
            self._running.pop(task.id, None)
            self._running[task.id] = task

    def mark_completed(self, task: Task) -> None:
        """The caller already called `task.mark_completed(result)`."""
        with self._lock:
            self._running.pop(task.id, None)
            self._completed[task.id] = task

    def mark_failed(self, task: Task) -> None:
        """The caller already called `task.mark_failed(error)`/`mark_timeout(reason)`."""
        with self._lock:
            self._running.pop(task.id, None)
            self._failed[task.id] = task

    def get(self, task_id: str) -> Optional[Task]:
        with self._lock:
            return self._all.get(task_id)

    def pending_count(self) -> int:
        with self._lock:
            return len(self._pending)

    def running_count(self) -> int:
        with self._lock:
            return len(self._running)

    def completed_count(self) -> int:
        with self._lock:
            return len(self._completed)

    def failed_count(self) -> int:
        with self._lock:
            return len(self._failed)

    def snapshot(self) -> Dict[str, int]:
        return {
            "total": len(self._all),
            "pending": self.pending_count(),
            "running": self.running_count(),
            "completed": self.completed_count(),
            "failed": self.failed_count(),
        }
