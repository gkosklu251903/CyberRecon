"""Ders 46 item 3's "Worker kayıtlarını tutmak" / item 12's Load Balancing inputs.

NodeManager is the Coordinator's registry of every worker node it knows about - who's
registered, who's online/offline (item 13), and how loaded each one currently is (item
12's `Worker1 20% / Worker2 80%` picture). It never talks to a worker directly (that's
core/distributed/dispatcher.py's job) - it only tracks state.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from models.task import utc_now_iso

NODE_ONLINE = "ONLINE"
NODE_OFFLINE = "OFFLINE"

NODE_STATUSES = (NODE_ONLINE, NODE_OFFLINE)


@dataclass
class NodeInfo(object):
    node_id: str
    status: str = NODE_ONLINE
    max_concurrent_tasks: int = 1
    registered_at: str = field(default_factory=utc_now_iso)
    last_heartbeat_at: Optional[str] = None
    running_task_ids: List[str] = field(default_factory=list)
    completed_tasks: int = 0
    failed_tasks: int = 0

    @property
    def load(self) -> float:
        """Item 12's load percentage (0.0-1.0) - how full this node's concurrent-task
        budget currently is."""
        if self.max_concurrent_tasks <= 0:
            return 1.0
        return len(self.running_task_ids) / self.max_concurrent_tasks

    @property
    def has_capacity(self) -> bool:
        return len(self.running_task_ids) < self.max_concurrent_tasks

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "status": self.status,
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "registered_at": self.registered_at,
            "last_heartbeat_at": self.last_heartbeat_at,
            "running_task_ids": list(self.running_task_ids),
            "completed_tasks": self.completed_tasks,
            "failed_tasks": self.failed_tasks,
            "load": round(self.load, 2),
        }


class NodeManager(object):
    def __init__(self) -> None:
        self._nodes: Dict[str, NodeInfo] = {}
        self._lock = threading.Lock()

    def register(self, node_id: str, max_concurrent_tasks: int = 1) -> NodeInfo:
        with self._lock:
            node = NodeInfo(node_id=node_id, max_concurrent_tasks=max_concurrent_tasks)
            self._nodes[node_id] = node
            return node

    def deregister(self, node_id: str) -> None:
        with self._lock:
            self._nodes.pop(node_id, None)

    def get(self, node_id: str) -> Optional[NodeInfo]:
        with self._lock:
            return self._nodes.get(node_id)

    def list_nodes(self) -> List[NodeInfo]:
        with self._lock:
            return list(self._nodes.values())

    def online_nodes(self) -> List[NodeInfo]:
        return [node for node in self.list_nodes() if node.status == NODE_ONLINE]

    def mark_heartbeat(self, node_id: str, timestamp: Optional[str] = None) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                return
            node.last_heartbeat_at = timestamp or utc_now_iso()
            node.status = NODE_ONLINE

    def mark_offline(self, node_id: str) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is not None:
                node.status = NODE_OFFLINE

    def task_started(self, node_id: str, task_id: str) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is not None and task_id not in node.running_task_ids:
                node.running_task_ids.append(task_id)

    def task_finished(self, node_id: str, task_id: str, success: bool) -> None:
        with self._lock:
            node = self._nodes.get(node_id)
            if node is None:
                return
            if task_id in node.running_task_ids:
                node.running_task_ids.remove(task_id)
            if success:
                node.completed_tasks += 1
            else:
                node.failed_tasks += 1
