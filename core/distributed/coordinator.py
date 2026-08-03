"""Ders 46 - the Coordinator.

Item 3's responsibilities, one method each:

    Worker kayıtlarını tutmak      -> register_worker/deregister_worker (NodeManager)
    Görev dağıtmak                 -> submit + dispatch_pending (Scheduler/Dispatcher)
    Worker durumunu izlemek        -> heartbeat/sweep_heartbeats (HeartbeatMonitor)
    Sonuçları toplamak             -> _on_task_result (ResultAggregator)
    Yeniden planlama yapmak        -> _on_task_result's retry-to-a-different-worker path

Safety boundary (repeated from every prior orchestration ders): the Coordinator only
ever coordinates the *existing* safe analysis pipeline (whatever `scan_fn` a worker was
built with) across more than one worker - it never runs, schedules, or retries an
exploit/privilege-escalation step.
"""

from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from core.distributed.aggregator import ResultAggregator
from core.distributed.cluster_state import ClusterState
from core.distributed.dispatcher import Dispatcher
from core.distributed.heartbeat import DEFAULT_TIMEOUT_SECONDS, HeartbeatMonitor
from core.distributed.node_manager import NodeManager
from core.distributed.scheduler import STRATEGY_LEAST_LOADED, Scheduler
from core.distributed.task_queue import TaskQueue
from core.distributed.worker import WorkerNode
from core.orchestrator.scan_orchestrator import ScanOrchestrator
from models.task import PRIORITY_MEDIUM, STATUS_COMPLETED, Task

DISTRIBUTED_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "distributed.yaml"

DEFAULT_HEARTBEAT_INTERVAL = 10
DEFAULT_RETRY_ATTEMPTS = 2


def load_distributed_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/distributed.yaml - same resilience convention every prior ders'
    loader already uses: a missing file/key degrades to `{}` / `.get(..., default)`."""
    resolved_path = path or DISTRIBUTED_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return data.get("distributed", data)


class Coordinator(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_distributed_config()

        self.node_manager = NodeManager()
        self.task_queue = TaskQueue()
        self.dispatcher = Dispatcher(self.node_manager, self.task_queue)
        self.aggregator = ResultAggregator()
        self.scheduler = Scheduler(
            self.node_manager,
            strategy=self.config.get("scheduler", {}).get("strategy", STRATEGY_LEAST_LOADED),
        )
        self.heartbeat_monitor = HeartbeatMonitor(
            self.node_manager,
            interval_seconds=self.config.get("heartbeat", DEFAULT_HEARTBEAT_INTERVAL),
            timeout_seconds=self.config.get("heartbeat_timeout", DEFAULT_TIMEOUT_SECONDS),
        )

        retry_config = self.config.get("retry", {})
        self.retry_enabled = retry_config.get("enabled", True)
        self.retry_attempts = retry_config.get("attempts", DEFAULT_RETRY_ATTEMPTS)

        self._workers: Dict[str, WorkerNode] = {}
        self._dispatch_lock = threading.Lock()

    # -- Item 3: worker registration ------------------------------------------------
    def register_worker(self, worker: WorkerNode) -> None:
        self.node_manager.register(worker.node_id, max_concurrent_tasks=worker.max_concurrent_tasks)
        self.dispatcher.register_handler(worker.node_id, worker.receive_task)
        worker.set_result_callback(self._on_task_result)
        worker.set_heartbeat_callback(self.heartbeat)
        self._workers[worker.node_id] = worker
        worker.start()
        # A freshly-registered worker is assumed alive immediately - it hasn't missed a
        # beat yet, so it shouldn't have to wait one full interval before being eligible
        # for work.
        self.heartbeat(worker.node_id)

    def deregister_worker(self, node_id: str) -> None:
        worker = self._workers.pop(node_id, None)
        if worker is not None:
            worker.stop()
        self.dispatcher.unregister_handler(node_id)
        self.node_manager.deregister(node_id)

    def shutdown(self) -> None:
        for node_id in list(self._workers):
            self.deregister_worker(node_id)

    # -- Item 10: heartbeat ----------------------------------------------------------
    def heartbeat(self, node_id: str) -> None:
        self.heartbeat_monitor.record(node_id)

    def sweep_heartbeats(self) -> List[str]:
        return self.heartbeat_monitor.sweep()

    # -- Item 5/7: submitting and dispatching work -------------------------------------
    def submit(
        self, raw_targets: List[str], module: str = "scan", priority: str = PRIORITY_MEDIUM
    ) -> Tuple[List[Task], List[Dict[str, Any]]]:
        """Validates every raw target the same way a single-machine scan already does
        (ScanOrchestrator.prepare - scope enforcement, normalization, job ids), then
        wraps each surviving one into a Task and enqueues it."""
        _, jobs, rejected = ScanOrchestrator().prepare(raw_targets)
        tasks: List[Task] = []
        for job in jobs:
            task = Task(id=job.job_id, target=job.target.url, module=module, priority=priority)
            task.metadata["_target_obj"] = job.target
            self.task_queue.enqueue(task)
            tasks.append(task)
        return tasks, list(rejected)

    def dispatch_pending(self) -> int:
        """Item 7/8 - assigns as many Pending tasks as there is available worker
        capacity for, right now. Returns how many were dispatched. Dequeues the
        highest-priority task *first*, then picks a worker for it - only that order
        lets item 11's "Retry -> Different Worker" exclude the node(s) this specific
        task already failed on."""
        dispatched = 0
        with self._dispatch_lock:
            while True:
                task = self.task_queue.dequeue_next()
                if task is None:
                    break

                exclude = set(task.metadata.get("_failed_workers", []))
                node = self.scheduler.select_worker(exclude=exclude)
                if node is None:
                    # No capacity anywhere right now - put it back and stop this pass;
                    # nothing about the next-highest-priority task would change that.
                    self.task_queue.requeue(task)
                    break

                if not self.dispatcher.dispatch(task, node):
                    self.task_queue.requeue(task)
                    break
                dispatched += 1
        return dispatched

    # -- Item 9/11: collecting results, rescheduling on failure -----------------------
    def _on_task_result(self, task: Task) -> None:
        """Item 4's "Send Result" destination. Runs on the reporting worker's own
        thread - every collaborator it touches (NodeManager/TaskQueue/ResultAggregator)
        is independently thread-safe."""
        success = task.status == STATUS_COMPLETED
        self.node_manager.task_finished(task.assigned_worker, task.id, success=success)

        if success:
            self.task_queue.mark_completed(task)
            self.aggregator.add(task)
        elif self.retry_enabled and task.attempts < self.retry_attempts:
            # Item 11's "Retry -> Different Worker" - remember who already failed this
            # task so the Scheduler steers around them next time if it can.
            failed_workers = task.metadata.setdefault("_failed_workers", [])
            if task.assigned_worker:
                failed_workers.append(task.assigned_worker)
            task.assigned_worker = None
            self.task_queue.requeue(task)
        else:
            self.task_queue.mark_failed(task)
            self.aggregator.add(task)

        self.dispatch_pending()

    # -- Item 13/17: cluster state -----------------------------------------------------
    def state(self) -> ClusterState:
        return ClusterState.capture(self.node_manager, self.task_queue)

    def run_to_completion(
        self, timeout: Optional[float] = None, poll_interval: float = 0.02
    ) -> Dict[str, Any]:
        """Dispatches everything currently queued and blocks (polling) until every task
        reaches a terminal state or `timeout` elapses - the synchronous, single-call
        shape the CLI/tests want instead of driving the event loop by hand."""
        self.dispatch_pending()
        start = time.monotonic()
        while self.task_queue.pending_count() or self.task_queue.running_count():
            if timeout is not None and (time.monotonic() - start) > timeout:
                break
            time.sleep(poll_interval)
        return self.aggregator.aggregate()
