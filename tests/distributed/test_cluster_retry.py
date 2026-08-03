import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.coordinator import Coordinator
from core.distributed.worker import WorkerNode


def _always_fails(target):
    raise RuntimeError("worker-bad is broken")


def _always_succeeds(target):
    return {"ok": True}


def test_a_task_that_fails_on_one_worker_is_retried_on_a_different_one_and_succeeds():
    """Ders 46 item 11: Task Failed -> Retry -> Different Worker."""
    coordinator = Coordinator(
        config={"retry": {"enabled": True, "attempts": 2}, "scheduler": {"strategy": "round_robin"}}
    )
    coordinator.register_worker(WorkerNode(scan_fn=_always_fails, node_id="worker-bad", retry_attempts=1))
    coordinator.register_worker(WorkerNode(scan_fn=_always_succeeds, node_id="worker-good", retry_attempts=1))

    try:
        coordinator.submit(["example.com"])
        result = coordinator.run_to_completion(timeout=5)

        assert result["completed"] == 1
        assert result["failed"] == 0
        assert coordinator.node_manager.get("worker-bad").failed_tasks == 1
        assert coordinator.node_manager.get("worker-good").completed_tasks == 1
    finally:
        coordinator.shutdown()


def test_a_task_is_permanently_failed_once_retry_attempts_are_exhausted():
    coordinator = Coordinator(config={"retry": {"enabled": True, "attempts": 1}})
    coordinator.register_worker(WorkerNode(scan_fn=_always_fails, node_id="worker-bad", retry_attempts=1))

    try:
        coordinator.submit(["example.com"])
        result = coordinator.run_to_completion(timeout=5)

        assert result["completed"] == 0
        assert result["failed"] == 1
        assert "worker-bad is broken" in next(iter(result["errors"].values()))
    finally:
        coordinator.shutdown()


def test_retry_disabled_fails_permanently_on_the_first_error():
    coordinator = Coordinator(config={"retry": {"enabled": False, "attempts": 5}})
    coordinator.register_worker(WorkerNode(scan_fn=_always_fails, node_id="worker-bad", retry_attempts=1))

    try:
        coordinator.submit(["example.com"])
        result = coordinator.run_to_completion(timeout=5)
        assert result["failed"] == 1
    finally:
        coordinator.shutdown()
