import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.distributed.aggregator import ResultAggregator
from models.task import Task


def test_aggregate_merges_completed_and_failed_tasks_into_one_unified_result():
    """Ders 46 item 9: Worker1/Worker2/Worker3 -> Aggregation -> Unified Result."""
    aggregator = ResultAggregator()

    completed = Task(id="T-1", target="a.example.com")
    completed.mark_completed({"findings": 3})
    aggregator.add(completed)

    failed = Task(id="T-2", target="b.example.com")
    failed.mark_failed("connection refused")
    aggregator.add(failed)

    result = aggregator.aggregate()
    assert result["total"] == 2
    assert result["completed"] == 1
    assert result["failed"] == 1
    assert result["results"] == {"a.example.com": {"findings": 3}}
    assert result["errors"] == {"b.example.com": "connection refused"}


def test_aggregate_with_no_tasks_yet():
    result = ResultAggregator().aggregate()
    assert result == {"total": 0, "completed": 0, "failed": 0, "results": {}, "errors": {}}


def test_adding_the_same_task_id_twice_overwrites_not_duplicates():
    aggregator = ResultAggregator()
    task = Task(id="T-1", target="a.example.com")
    task.mark_running()
    aggregator.add(task)
    task.mark_completed({"ok": True})
    aggregator.add(task)

    assert len(aggregator.snapshot()) == 1
    assert aggregator.aggregate()["completed"] == 1
