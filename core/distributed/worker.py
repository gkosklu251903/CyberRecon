"""Ders 46 item 4 - the Worker node.

    Receive Task -> Validate -> Execute -> Generate Result -> Send Result

A WorkerNode is a cluster participant. In this in-process implementation it runs on its
own background thread inside the same Python process as the Coordinator (a real network
transport - a separate OS process/container talking over a socket or queue - is item
20's future work); "distributed" here means a second way to *decide who* runs a scan,
never a second way to *run* one - Execute delegates straight to
core/orchestrator/worker.Worker + core/orchestrator/retry_manager.RetryManager, the
exact same machinery a plain single-machine multi-target scan already uses.
"""

from __future__ import annotations

import queue
import threading
import uuid
from typing import Any, Callable, Dict, List, Optional

from core.orchestrator.retry_manager import RetryManager
from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.worker import Worker as LocalWorker
from models.task import Task

_SHUTDOWN_SENTINEL = object()


class WorkerNode(object):
    def __init__(
        self,
        scan_fn: Callable[[Any], Dict[str, Any]],
        node_id: Optional[str] = None,
        max_concurrent_tasks: int = 1,
        retry_attempts: int = 1,
        heartbeat_interval_seconds: float = 10,
    ) -> None:
        self.node_id = node_id or f"worker-{uuid.uuid4().hex[:8]}"
        self.max_concurrent_tasks = max_concurrent_tasks
        self.heartbeat_interval_seconds = heartbeat_interval_seconds

        local_worker = LocalWorker(scan_fn)
        self._retry_manager = RetryManager(local_worker, max_attempts=max(1, retry_attempts))

        self._inbox: "queue.Queue[Any]" = queue.Queue()
        self._on_result: Optional[Callable[[Task], None]] = None
        self._on_heartbeat: Optional[Callable[[str], None]] = None

        self._worker_threads: List[threading.Thread] = []
        self._heartbeat_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

    def set_result_callback(self, callback: Callable[[Task], None]) -> None:
        """Item 4's "Send Result" destination - normally
        core/distributed/coordinator.Coordinator._on_task_result."""
        self._on_result = callback

    def set_heartbeat_callback(self, callback: Callable[[str], None]) -> None:
        self._on_heartbeat = callback

    def start(self) -> None:
        self._stop_event.clear()
        self._worker_threads = [
            threading.Thread(target=self._run_loop, daemon=True, name=f"{self.node_id}-{index}")
            for index in range(max(1, self.max_concurrent_tasks))
        ]
        for thread in self._worker_threads:
            thread.start()

        if self._on_heartbeat is not None:
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_loop, daemon=True, name=f"{self.node_id}-heartbeat"
            )
            self._heartbeat_thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        for _ in self._worker_threads:
            self._inbox.put(_SHUTDOWN_SENTINEL)
        for thread in self._worker_threads:
            thread.join(timeout=timeout)
        if self._heartbeat_thread is not None:
            self._heartbeat_thread.join(timeout=timeout)

    def receive_task(self, task: Task) -> None:
        """Item 4's "Receive Task" - queued for this node's own execution thread(s), so
        a slow Dispatcher.dispatch() call never blocks on the task actually finishing."""
        self._inbox.put(task)

    def _run_loop(self) -> None:
        while True:
            item = self._inbox.get()
            if item is _SHUTDOWN_SENTINEL:
                return
            self._execute(item)

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(timeout=self.heartbeat_interval_seconds):
            if self._on_heartbeat is not None:
                self._on_heartbeat(self.node_id)

    def _execute(self, task: Task) -> None:
        """Item 4's Validate -> Execute -> Generate Result."""
        target_obj = task.metadata.get("_target_obj")
        if target_obj is None:
            task.mark_failed("Task has no resolved target to scan.")
            self._send_result(task)
            return

        task.mark_running()
        job = ScanJob(job_id=task.id, target=target_obj)
        self._retry_manager.execute(job)
        task.attempts = job.attempts or task.attempts

        if job.status == ScanJobStatus.COMPLETED:
            task.mark_completed(job.result or {})
        elif job.status == ScanJobStatus.TIMEOUT:
            task.mark_timeout(job.error or "Task timed out.")
        else:
            task.mark_failed(job.error or "Task failed for an unknown reason.")

        self._send_result(task)

    def _send_result(self, task: Task) -> None:
        if self._on_result is not None:
            self._on_result(task)
