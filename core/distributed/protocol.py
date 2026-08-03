"""Ders 46 item 20's forward-compatibility seam - the Coordinator<->Worker protocol.

Every exchange between a Coordinator and a worker node goes through these plain,
JSON-serializable messages instead of a raw Python object reference or an ad-hoc
positional-argument call. Today's transport is in-process (a worker "node" runs on a
background thread inside the same Python interpreter as the Coordinator - real network
transport, Docker, and a message-queue backend are explicitly future work per the
lesson's own "Gelecek Genişletmeler"). Because every message here is already a small,
serializable dataclass, swapping in a real transport later means replacing how these
messages travel (a socket, an HTTP call, a queue), never what they contain or how the
Coordinator/Scheduler/Dispatcher reason about them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

MESSAGE_REGISTER = "REGISTER"
MESSAGE_DEREGISTER = "DEREGISTER"
MESSAGE_HEARTBEAT = "HEARTBEAT"
MESSAGE_TASK_ASSIGN = "TASK_ASSIGN"
MESSAGE_TASK_RESULT = "TASK_RESULT"

MESSAGE_TYPES = (
    MESSAGE_REGISTER,
    MESSAGE_DEREGISTER,
    MESSAGE_HEARTBEAT,
    MESSAGE_TASK_ASSIGN,
    MESSAGE_TASK_RESULT,
)


@dataclass
class RegisterMessage(object):
    """A worker node announcing itself to the Coordinator (item 3's "Worker kayıtlarını
    tutmak")."""

    node_id: str
    max_concurrent_tasks: int = 1
    capabilities: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": MESSAGE_REGISTER,
            "node_id": self.node_id,
            "max_concurrent_tasks": self.max_concurrent_tasks,
            "capabilities": list(self.capabilities),
        }


@dataclass
class HeartbeatMessage(object):
    """Item 10's periodic liveness signal."""

    node_id: str
    timestamp: str
    running_task_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": MESSAGE_HEARTBEAT,
            "node_id": self.node_id,
            "timestamp": self.timestamp,
            "running_task_ids": list(self.running_task_ids),
        }


@dataclass
class TaskAssignMessage(object):
    """Item 8's Dispatcher -> worker delivery."""

    task_id: str
    payload: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {"type": MESSAGE_TASK_ASSIGN, "task_id": self.task_id, "payload": self.payload}


@dataclass
class TaskResultMessage(object):
    """Item 4's "Send Result" - worker -> Coordinator."""

    task_id: str
    node_id: str
    status: str
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": MESSAGE_TASK_RESULT,
            "task_id": self.task_id,
            "node_id": self.node_id,
            "status": self.status,
            "result": self.result,
            "error": self.error,
        }
