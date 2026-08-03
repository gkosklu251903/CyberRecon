import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.worker import WorkerNode
from models.target import Target
from models.task import Task


def _task_for(target_raw="example.com", task_id="T-1"):
    task = Task(id=task_id, target=target_raw)
    task.metadata["_target_obj"] = Target(raw=target_raw)
    return task


def _wait_for(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def test_worker_node_executes_a_task_and_reports_completion():
    """Ders 46 item 4: Receive Task -> Validate -> Execute -> Generate Result -> Send
    Result."""
    results = []
    node = WorkerNode(scan_fn=lambda target: {"ok": True, "host": target.host}, node_id="worker-1")
    node.set_result_callback(results.append)
    node.start()
    try:
        node.receive_task(_task_for())
        assert _wait_for(lambda: results)
    finally:
        node.stop()

    task = results[0]
    assert task.status == "COMPLETED"
    assert task.result["ok"] is True
    assert task.attempts == 1


def test_worker_node_reports_failure_after_exhausting_retries():
    def _always_fails(target):
        raise RuntimeError("scan blew up")

    results = []
    node = WorkerNode(scan_fn=_always_fails, node_id="worker-1", retry_attempts=2)
    node.set_result_callback(results.append)
    node.start()
    try:
        node.receive_task(_task_for())
        assert _wait_for(lambda: results)
    finally:
        node.stop()

    task = results[0]
    assert task.status == "FAILED"
    assert "scan blew up" in task.error
    assert task.attempts == 2


def test_a_task_with_no_resolved_target_fails_validation_without_running_scan_fn():
    calls = []
    results = []
    node = WorkerNode(scan_fn=lambda target: calls.append(target) or {}, node_id="worker-1")
    node.set_result_callback(results.append)
    node.start()
    try:
        node.receive_task(Task(id="T-1", target="example.com"))  # no _target_obj set
        assert _wait_for(lambda: results)
    finally:
        node.stop()

    assert results[0].status == "FAILED"
    assert calls == []


def test_heartbeat_callback_fires_on_the_configured_interval():
    beats = []
    node = WorkerNode(scan_fn=lambda target: {}, node_id="worker-1", heartbeat_interval_seconds=0.05)
    node.set_heartbeat_callback(beats.append)
    node.start()
    try:
        assert _wait_for(lambda: len(beats) >= 2, timeout=1.0)
    finally:
        node.stop()

    assert all(node_id == "worker-1" for node_id in beats)
