"""Ders 46 item 13/17 - the Cluster State snapshot.

    Cluster
    Workers: 5   Online: 4   Offline: 1
    Tasks: 42    Running: 8

One immutable snapshot of the whole cluster at a point in time - what `cluster status`
(item 14) and `--format json` (item 17) both render from.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict

from core.distributed.node_manager import NodeManager
from core.distributed.task_queue import TaskQueue


@dataclass
class ClusterState(object):
    workers_total: int
    workers_online: int
    workers_offline: int
    tasks_total: int
    tasks_pending: int
    tasks_running: int
    tasks_completed: int
    tasks_failed: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "workers": self.workers_total,
            "online": self.workers_online,
            "offline": self.workers_offline,
            "tasks": self.tasks_total,
            "pending_tasks": self.tasks_pending,
            "running_tasks": self.tasks_running,
            "completed_tasks": self.tasks_completed,
            "failed_tasks": self.tasks_failed,
        }

    @classmethod
    def capture(cls, node_manager: NodeManager, task_queue: TaskQueue) -> "ClusterState":
        nodes = node_manager.list_nodes()
        online = sum(1 for node in nodes if node.status == "ONLINE")
        tasks = task_queue.snapshot()
        return cls(
            workers_total=len(nodes),
            workers_online=online,
            workers_offline=len(nodes) - online,
            tasks_total=tasks["total"],
            tasks_pending=tasks["pending"],
            tasks_running=tasks["running"],
            tasks_completed=tasks["completed"],
            tasks_failed=tasks["failed"],
        )
