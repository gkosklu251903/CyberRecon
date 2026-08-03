import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.orchestrator.parallel_executor import ParallelExecutor
from core.orchestrator.retry_manager import RetryManager
from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.worker import Worker
from models.target import Target


def _jobs(count: int) -> list[ScanJob]:
    return [ScanJob(job_id=f"T{i:02d}", target=Target(raw=f"target{i}.example.com")) for i in range(count)]


def test_runs_all_jobs_and_returns_completed_results():
    worker = Worker(scan_fn=lambda target: {"decision_report": {"risk_level": "Low"}})
    executor = ParallelExecutor(retry_manager=RetryManager(worker=worker), max_workers=3, show_progress=False)

    results = executor.run(_jobs(5))

    assert len(results) == 5
    assert all(job.status == ScanJobStatus.COMPLETED for job in results)


def test_empty_job_list_returns_empty_without_error():
    worker = Worker(scan_fn=lambda target: {})
    executor = ParallelExecutor(retry_manager=RetryManager(worker=worker), max_workers=3, show_progress=False)
    assert executor.run([]) == []


def test_error_isolation_one_failing_target_does_not_stop_the_rest():
    def _scan_fn(target):
        if target.raw == "target2.example.com":
            raise RuntimeError("boom")
        return {"decision_report": {"risk_level": "Low"}}

    worker = Worker(scan_fn=_scan_fn)
    executor = ParallelExecutor(retry_manager=RetryManager(worker=worker), max_workers=3, show_progress=False)

    results = executor.run(_jobs(4))
    by_target = {job.target.raw: job.status for job in results}

    assert by_target["target2.example.com"] == ScanJobStatus.FAILED
    assert by_target["target0.example.com"] == ScanJobStatus.COMPLETED
    assert by_target["target1.example.com"] == ScanJobStatus.COMPLETED
    assert by_target["target3.example.com"] == ScanJobStatus.COMPLETED


def test_respects_max_workers_concurrency_limit():
    active = {"count": 0, "max": 0}
    lock = threading.Lock()

    def _scan_fn(target):
        with lock:
            active["count"] += 1
            active["max"] = max(active["max"], active["count"])
        time.sleep(0.05)
        with lock:
            active["count"] -= 1
        return {}

    worker = Worker(scan_fn=_scan_fn)
    executor = ParallelExecutor(retry_manager=RetryManager(worker=worker), max_workers=2, show_progress=False)

    executor.run(_jobs(6))

    assert active["max"] <= 2


def test_on_job_complete_callback_invoked_once_per_job():
    completed = []
    worker = Worker(scan_fn=lambda target: {})
    executor = ParallelExecutor(
        retry_manager=RetryManager(worker=worker),
        max_workers=3,
        show_progress=False,
        on_job_complete=lambda job: completed.append(job.job_id),
    )

    executor.run(_jobs(5))

    assert sorted(completed) == [f"T{i:02d}" for i in range(5)]


def test_zero_or_negative_max_workers_is_clamped_to_one():
    executor = ParallelExecutor(
        retry_manager=RetryManager(worker=Worker(scan_fn=lambda t: {})), max_workers=0
    )
    assert executor.max_workers == 1
