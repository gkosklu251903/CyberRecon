import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.orchestrator.retry_manager import RetryManager
from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.worker import Worker
from models.target import Target


def _job() -> ScanJob:
    return ScanJob(job_id="T01", target=Target(raw="example.com"))


def test_succeeds_on_first_attempt_without_retrying():
    calls = {"count": 0}

    def _scan_fn(target):
        calls["count"] += 1
        return {"ok": True}

    manager = RetryManager(worker=Worker(scan_fn=_scan_fn), max_attempts=3)
    job = _job()
    manager.execute(job)

    assert job.status == ScanJobStatus.COMPLETED
    assert calls["count"] == 1
    assert job.attempts == 1


def test_retries_until_success():
    calls = {"count": 0}

    def _scan_fn(target):
        calls["count"] += 1
        if calls["count"] < 3:
            raise RuntimeError("transient error")
        return {"ok": True}

    manager = RetryManager(worker=Worker(scan_fn=_scan_fn), max_attempts=5)
    job = _job()
    manager.execute(job)

    assert job.status == ScanJobStatus.COMPLETED
    assert calls["count"] == 3
    assert job.attempts == 3


def test_gives_up_after_max_attempts():
    calls = {"count": 0}

    def _always_fails(target):
        calls["count"] += 1
        raise RuntimeError("permanent error")

    manager = RetryManager(worker=Worker(scan_fn=_always_fails), max_attempts=3)
    job = _job()
    manager.execute(job)

    assert job.status == ScanJobStatus.FAILED
    assert calls["count"] == 3
    assert job.attempts == 3
    assert len(job.errors) == 3


def test_disabled_retry_only_tries_once_even_with_high_max_attempts():
    calls = {"count": 0}

    def _always_fails(target):
        calls["count"] += 1
        raise RuntimeError("error")

    manager = RetryManager(worker=Worker(scan_fn=_always_fails), max_attempts=5, enabled=False)
    job = _job()
    manager.execute(job)

    assert calls["count"] == 1
    assert job.attempts == 1


def test_max_attempts_below_one_is_clamped_to_one():
    manager = RetryManager(worker=Worker(scan_fn=lambda target: {}), max_attempts=0)
    assert manager.max_attempts == 1


def test_retries_a_timed_out_target_too():
    import time

    calls = {"count": 0}

    def _scan_fn(target):
        calls["count"] += 1
        if calls["count"] == 1:
            time.sleep(0.1)
        return {"ok": True}

    manager = RetryManager(worker=Worker(scan_fn=_scan_fn, timeout=0.02), max_attempts=2)
    job = _job()
    manager.execute(job)

    assert calls["count"] == 2
    assert job.status == ScanJobStatus.COMPLETED
