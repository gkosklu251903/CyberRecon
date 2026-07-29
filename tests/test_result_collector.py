import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.orchestrator.result_collector import ResultCollector
from core.orchestrator.scan_job import ScanJob
from models.target import Target


def _job(name: str) -> ScanJob:
    return ScanJob(job_id=name, target=Target(raw=f"{name}.example.com"))


def test_submit_and_snapshot():
    collector = ResultCollector()
    collector.submit(_job("a"))
    collector.submit(_job("b"))

    snapshot = collector.snapshot()
    assert [job.job_id for job in snapshot] == ["a", "b"]


def test_count():
    collector = ResultCollector()
    assert collector.count() == 0
    collector.submit(_job("a"))
    assert collector.count() == 1


def test_snapshot_is_a_copy_not_a_live_view():
    collector = ResultCollector()
    collector.submit(_job("a"))
    snapshot = collector.snapshot()
    collector.submit(_job("b"))

    assert len(snapshot) == 1


def test_thread_safe_under_concurrent_submits():
    """Ders 30 item 7: many worker threads submitting at once must never lose a result
    or interleave into a corrupt list - every submitted job must show up exactly once."""
    collector = ResultCollector()
    job_count = 200
    jobs = [_job(str(i)) for i in range(job_count)]

    threads = [threading.Thread(target=collector.submit, args=(job,)) for job in jobs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    snapshot = collector.snapshot()
    assert len(snapshot) == job_count
    assert {job.job_id for job in snapshot} == {str(i) for i in range(job_count)}
