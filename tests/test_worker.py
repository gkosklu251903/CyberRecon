import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.worker import Worker
from models.target import Target


def _job() -> ScanJob:
    return ScanJob(job_id="T01", target=Target(raw="example.com"))


def test_worker_marks_completed_on_success():
    worker = Worker(scan_fn=lambda target: {"decision_report": {"risk_level": "Low"}})
    job = _job()

    worker.run(job)

    assert job.status == ScanJobStatus.COMPLETED
    assert job.result == {"decision_report": {"risk_level": "Low"}}
    assert job.duration is not None


def test_worker_marks_failed_on_exception():
    def _raise(target):
        raise RuntimeError("DNS error")

    worker = Worker(scan_fn=_raise)
    job = _job()

    worker.run(job)

    assert job.status == ScanJobStatus.FAILED
    assert job.error == "DNS error"


def test_worker_never_raises_even_on_scan_fn_exception():
    worker = Worker(scan_fn=lambda target: (_ for _ in ()).throw(ValueError("boom")))
    job = _job()
    worker.run(job)  # must not raise
    assert job.status == ScanJobStatus.FAILED


def test_worker_marks_timeout_when_scan_fn_is_too_slow():
    def _slow(target):
        time.sleep(0.3)
        return {}

    worker = Worker(scan_fn=_slow, timeout=0.05)
    job = _job()

    worker.run(job)

    assert job.status == ScanJobStatus.TIMEOUT
    assert "0.05" in job.error


def test_worker_without_timeout_runs_unbounded_scan_fn():
    def _slow(target):
        time.sleep(0.05)
        return {"ok": True}

    worker = Worker(scan_fn=_slow, timeout=None)
    job = _job()

    worker.run(job)

    assert job.status == ScanJobStatus.COMPLETED


def test_worker_passes_target_object_not_url_string():
    seen = {}

    def _scan_fn(target):
        seen["target"] = target
        return {}

    worker = Worker(scan_fn=_scan_fn)
    job = _job()
    worker.run(job)

    assert seen["target"] is job.target
