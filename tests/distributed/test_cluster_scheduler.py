import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.node_manager import NodeManager
from core.distributed.scheduler import Scheduler


def test_least_loaded_picks_the_worker_with_the_smallest_load_fraction():
    """Ders 46 item 12's Worker1 20% / Worker2 80% -> new task goes to Worker1."""
    manager = NodeManager()
    manager.register("worker-1", max_concurrent_tasks=5)
    manager.register("worker-2", max_concurrent_tasks=5)
    manager.task_started("worker-1", "t1")  # 1/5 = 20%
    for task_id in ("t2", "t3", "t4"):
        manager.task_started("worker-2", task_id)  # 3/5 = 60% (still less than full)

    node = Scheduler(manager, strategy="least_loaded").select_worker()
    assert node.node_id == "worker-1"


def test_round_robin_cycles_through_online_workers():
    manager = NodeManager()
    manager.register("worker-1")
    manager.register("worker-2")
    scheduler = Scheduler(manager, strategy="round_robin")

    picks = [scheduler.select_worker().node_id for _ in range(4)]
    assert picks == ["worker-1", "worker-2", "worker-1", "worker-2"]


def test_offline_workers_are_never_selected():
    manager = NodeManager()
    manager.register("worker-1")
    manager.mark_offline("worker-1")

    assert Scheduler(manager).select_worker() is None


def test_a_worker_at_full_capacity_is_never_selected():
    manager = NodeManager()
    manager.register("worker-1", max_concurrent_tasks=1)
    manager.task_started("worker-1", "t1")

    assert Scheduler(manager).select_worker() is None


def test_exclude_is_honored_when_another_worker_has_capacity():
    """Ders 46 item 11 - a task retried after failing on worker-1 should land on
    worker-2 if it's available."""
    manager = NodeManager()
    manager.register("worker-1")
    manager.register("worker-2")

    node = Scheduler(manager).select_worker(exclude={"worker-1"})
    assert node.node_id == "worker-2"


def test_exclude_is_ignored_when_it_is_the_only_capacity_left():
    """Retrying nowhere helps no one - a single-worker cluster must still get the task
    back to its only worker."""
    manager = NodeManager()
    manager.register("worker-1")

    node = Scheduler(manager).select_worker(exclude={"worker-1"})
    assert node.node_id == "worker-1"
