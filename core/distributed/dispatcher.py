"""Ders 46 item 8 - the Dispatcher.

    HTTP Scan -> Worker-2

Delivers one already-scheduled Task to the worker node the Scheduler picked. In this
in-process implementation "delivery" is a direct call into the target
core/distributed/worker.WorkerNode's inbox (see protocol.py's note on today's transport
being in-process) - a real network transport would only change `_handlers`' values from
in-process callables into HTTP/queue clients.
"""

from __future__ import annotations

from typing import Callable, Dict

from core.distributed.node_manager import NodeInfo, NodeManager
from core.distributed.task_queue import TaskQueue
from models.task import Task


class Dispatcher(object):
    def __init__(self, node_manager: NodeManager, task_queue: TaskQueue) -> None:
        self.node_manager = node_manager
        self.task_queue = task_queue
        self._handlers: Dict[str, Callable[[Task], None]] = {}

    def register_handler(self, node_id: str, handler: Callable[[Task], None]) -> None:
        self._handlers[node_id] = handler

    def unregister_handler(self, node_id: str) -> None:
        self._handlers.pop(node_id, None)

    def dispatch(self, task: Task, node: NodeInfo) -> bool:
        """Item 4's "Receive Task" starts here. Returns False (and leaves the task
        untouched) if this node has no registered handler - the caller should requeue
        it rather than lose it."""
        handler = self._handlers.get(node.node_id)
        if handler is None:
            return False

        task.mark_assigned(node.node_id)
        self.node_manager.task_started(node.node_id, task.id)
        self.task_queue.mark_running(task)
        handler(task)
        return True
