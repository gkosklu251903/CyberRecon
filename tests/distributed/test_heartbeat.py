import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.heartbeat import HeartbeatMonitor
from core.distributed.node_manager import NodeManager


def test_a_node_that_never_missed_a_beat_stays_online():
    manager = NodeManager()
    manager.register("worker-1")
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monitor = HeartbeatMonitor(manager, timeout_seconds=30, clock=lambda: now)

    monitor.record("worker-1", timestamp=now.isoformat())
    assert monitor.sweep() == []
    assert manager.get("worker-1").status == "ONLINE"


def test_a_node_that_misses_its_timeout_window_is_marked_offline():
    """Ders 46 item 10: Heartbeat alınmazsa -> Worker Offline."""
    manager = NodeManager()
    manager.register("worker-1")
    started_at = datetime(2026, 1, 1, tzinfo=timezone.utc)
    manager.mark_heartbeat("worker-1", timestamp=started_at.isoformat())

    later = started_at + timedelta(seconds=61)
    monitor = HeartbeatMonitor(manager, timeout_seconds=30, clock=lambda: later)

    assert monitor.sweep() == ["worker-1"]
    assert manager.get("worker-1").status == "OFFLINE"


def test_a_node_that_never_sent_a_first_heartbeat_is_left_alone():
    """It may simply not have run a task yet - not the same as having gone silent."""
    manager = NodeManager()
    manager.register("worker-1")
    monitor = HeartbeatMonitor(manager, timeout_seconds=30, clock=lambda: datetime.now(timezone.utc))

    assert monitor.sweep() == []
    assert manager.get("worker-1").status == "ONLINE"


def test_an_offline_node_that_heartbeats_again_comes_back_online():
    manager = NodeManager()
    manager.register("worker-1")
    manager.mark_offline("worker-1")

    HeartbeatMonitor(manager).record("worker-1")
    assert manager.get("worker-1").status == "ONLINE"
