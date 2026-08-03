import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.coordinator import Coordinator
from core.distributed.worker import WorkerNode


def _fast_scan(target):
    return {"host": target.host, "findings": []}


def _make_coordinator(**config_overrides):
    config = {
        "heartbeat": 10,
        "heartbeat_timeout": 30,
        "retry": {"enabled": True, "attempts": 2},
        "scheduler": {"strategy": "least_loaded"},
    }
    config.update(config_overrides)
    return Coordinator(config=config)


def test_submitting_and_running_targets_to_completion_produces_a_unified_result():
    """Ders 46's whole pipeline: Coordinator -> Workers -> Aggregator -> Final Result."""
    coordinator = _make_coordinator()
    coordinator.register_worker(WorkerNode(scan_fn=_fast_scan, node_id="worker-1"))
    coordinator.register_worker(WorkerNode(scan_fn=_fast_scan, node_id="worker-2"))

    try:
        tasks, rejected = coordinator.submit(["example.com", "test.example.com"])
        assert rejected == []
        assert len(tasks) == 2

        result = coordinator.run_to_completion(timeout=5)

        assert result["total"] == 2
        assert result["completed"] == 2
        assert result["failed"] == 0
        assert set(result["results"].keys()) == {task.target for task in tasks}
    finally:
        coordinator.shutdown()


def test_cluster_state_reflects_registered_workers_and_task_counts():
    coordinator = _make_coordinator()
    coordinator.register_worker(WorkerNode(scan_fn=_fast_scan, node_id="worker-1"))

    try:
        coordinator.submit(["example.com"])
        state_before = coordinator.state()
        assert state_before.workers_total == 1
        assert state_before.workers_online == 1

        coordinator.run_to_completion(timeout=5)
        state_after = coordinator.state()
        assert state_after.tasks_completed == 1
        assert state_after.tasks_pending == 0
        assert state_after.tasks_running == 0
    finally:
        coordinator.shutdown()


def test_deregistering_a_worker_stops_it_from_receiving_new_tasks():
    coordinator = _make_coordinator()
    coordinator.register_worker(WorkerNode(scan_fn=_fast_scan, node_id="worker-1"))
    coordinator.deregister_worker("worker-1")

    coordinator.submit(["example.com"])
    dispatched = coordinator.dispatch_pending()

    assert dispatched == 0
    assert coordinator.task_queue.pending_count() == 1
