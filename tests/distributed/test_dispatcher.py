import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.dispatcher import Dispatcher
from core.distributed.node_manager import NodeManager
from core.distributed.task_queue import TaskQueue
from models.task import Task


def test_dispatch_delivers_the_task_to_the_registered_handler():
    """Ders 46 item 8: HTTP Scan -> Worker-2."""
    manager = NodeManager()
    node = manager.register("worker-2")
    queue = TaskQueue()
    dispatcher = Dispatcher(manager, queue)

    received = []
    dispatcher.register_handler("worker-2", received.append)

    task = Task(id="T-1", target="example.com")
    queue.enqueue(task)
    assert dispatcher.dispatch(task, node) is True

    assert received == [task]
    assert task.status == "ASSIGNED"
    assert task.assigned_worker == "worker-2"
    assert "T-1" in node.running_task_ids
    assert queue.running_count() == 1


def test_dispatch_returns_false_when_no_handler_is_registered():
    manager = NodeManager()
    node = manager.register("worker-1")
    dispatcher = Dispatcher(manager, TaskQueue())

    task = Task(id="T-1", target="example.com")
    assert dispatcher.dispatch(task, node) is False
    assert task.status == "PENDING"


def test_unregister_handler_stops_future_dispatches():
    manager = NodeManager()
    node = manager.register("worker-1")
    dispatcher = Dispatcher(manager, TaskQueue())
    dispatcher.register_handler("worker-1", lambda task: None)
    dispatcher.unregister_handler("worker-1")

    task = Task(id="T-1", target="example.com")
    assert dispatcher.dispatch(task, node) is False
