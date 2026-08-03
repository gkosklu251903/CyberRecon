"""Ders 46 item 10 - the Heartbeat Monitor.

    Worker -> Heartbeat -> Coordinator

Every registered worker node sends a heartbeat on its own timer (core/distributed/
worker.WorkerNode runs a small background thread for this); the Coordinator's
HeartbeatMonitor.sweep() is called periodically and marks any node that hasn't been
heard from within `timeout_seconds` OFFLINE, so the Scheduler (item 12) stops sending it
new work.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable, List, Optional

from core.distributed.node_manager import NODE_ONLINE, NodeManager

DEFAULT_INTERVAL_SECONDS = 10
DEFAULT_TIMEOUT_SECONDS = 30


class HeartbeatMonitor(object):
    def __init__(
        self,
        node_manager: NodeManager,
        interval_seconds: float = DEFAULT_INTERVAL_SECONDS,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.node_manager = node_manager
        self.interval_seconds = interval_seconds
        self.timeout_seconds = timeout_seconds
        self._clock = clock

    def record(self, node_id: str, timestamp: Optional[str] = None) -> None:
        """A worker's own periodic beat lands here (item 10's "Worker -> Heartbeat")."""
        self.node_manager.mark_heartbeat(node_id, timestamp)

    def sweep(self) -> List[str]:
        """The Coordinator's side of item 10 - call periodically. Returns the node ids
        newly marked OFFLINE this sweep (a node that never sent a first heartbeat at all
        is left alone - it may simply not have executed a task yet; only a node that
        *was* online and has gone quiet is marked down)."""
        now = self._clock()
        newly_offline: List[str] = []
        for node in self.node_manager.list_nodes():
            if node.status != NODE_ONLINE or not node.last_heartbeat_at:
                continue
            last_seen = datetime.fromisoformat(node.last_heartbeat_at)
            if (now - last_seen).total_seconds() > self.timeout_seconds:
                self.node_manager.mark_offline(node.node_id)
                newly_offline.append(node.node_id)
        return newly_offline
