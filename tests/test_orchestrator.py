import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.scan_orchestrator import ScanOrchestrator
from core.orchestrator.target_queue import TargetQueue
from core.passive_recon.scope_manager import ScopeConfig, ScopeManager
from models.target import Target


class FakeClock:
    """Deterministic, monotonically increasing clock for reproducible durations/scan IDs."""

    def __init__(self, start: datetime) -> None:
        self.current = start

    def __call__(self) -> datetime:
        value = self.current
        self.current += timedelta(seconds=1)
        return value


def _completed_result(risk: str) -> dict:
    return {
        "decision_report": {"risk_level": risk},
        "decision_engine": {"priority_findings": [{"title": "x"}]},
    }


# --------------------------------------------------------------------------------------
# TargetQueue
# --------------------------------------------------------------------------------------


def test_queue_is_fifo():
    queue = TargetQueue()
    queue.enqueue(Target(raw="a.com"))
    queue.enqueue(Target(raw="b.com"))

    assert len(queue) == 2
    assert queue.dequeue().raw == "a.com"
    assert queue.dequeue().raw == "b.com"
    assert queue.dequeue() is None


def test_queue_drain_empties_and_preserves_order():
    queue = TargetQueue([Target(raw="a.com"), Target(raw="b.com"), Target(raw="c.com")])
    drained = queue.drain()
    assert [t.raw for t in drained] == ["a.com", "b.com", "c.com"]
    assert queue.is_empty()


# --------------------------------------------------------------------------------------
# ScanJob
# --------------------------------------------------------------------------------------


def test_scan_job_starts_queued():
    job = ScanJob(job_id="20260729-001-T01", target=Target(raw="example.com"))
    assert job.status == ScanJobStatus.QUEUED


def test_scan_job_mark_completed_extracts_findings_and_risk():
    job = ScanJob(job_id="T01", target=Target(raw="example.com"))
    job.mark_completed(_completed_result("High"))

    assert job.status == ScanJobStatus.COMPLETED
    assert job.risk_level() == "High"
    assert len(job.findings) == 1
    assert job.completed_at is not None


def test_scan_job_mark_failed_records_error():
    job = ScanJob(job_id="T01", target=Target(raw="example.com"))
    job.mark_failed("DNS error")

    assert job.status == ScanJobStatus.FAILED
    assert job.error == "DNS error"
    assert "DNS error" in job.errors


def test_scan_job_mark_cancelled():
    job = ScanJob(job_id="T01", target=Target(raw="example.com"))
    job.mark_cancelled()
    assert job.status == ScanJobStatus.CANCELLED


def test_scan_job_risk_level_none_before_completion():
    job = ScanJob(job_id="T01", target=Target(raw="example.com"))
    assert job.risk_level() is None


# --------------------------------------------------------------------------------------
# ScanOrchestrator.prepare - validation, scope enforcement, job IDs
# --------------------------------------------------------------------------------------


def test_prepare_rejects_invalid_targets():
    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare(["example.com", "invalid target"])

    assert [job.target.raw for job in jobs] == ["example.com"]
    assert len(rejected) == 1
    assert rejected[0]["target"] == "invalid target"
    assert rejected[0]["status"] == "INVALID"


def test_prepare_assigns_sequential_job_ids():
    orchestrator = ScanOrchestrator()
    scan_id, jobs, _ = orchestrator.prepare(["a.com", "b.com", "c.com"], scan_id="20260729-001")

    assert [job.job_id for job in jobs] == ["20260729-001-T01", "20260729-001-T02", "20260729-001-T03"]


def test_prepare_with_no_scope_manager_accepts_everything():
    orchestrator = ScanOrchestrator(scope_manager=None)
    _, jobs, rejected = orchestrator.prepare(["example.com", "totally-unrelated.org"])

    assert len(jobs) == 2
    assert rejected == []


def test_prepare_enforces_scope_when_configured():
    scope_manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"], allow_subdomains=True))
    orchestrator = ScanOrchestrator(scope_manager=scope_manager)

    _, jobs, rejected = orchestrator.prepare(["example.com", "api.example.com", "unrelated.org"])

    assert {job.target.raw for job in jobs} == {"example.com", "api.example.com"}
    assert len(rejected) == 1
    assert rejected[0]["target"] == "unrelated.org"
    assert rejected[0]["status"] == "OUT_OF_SCOPE"


def test_prepare_marks_accepted_target_status_and_scope():
    scope_manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"]))
    orchestrator = ScanOrchestrator(scope_manager=scope_manager)
    _, jobs, _ = orchestrator.prepare(["example.com"])

    assert jobs[0].target.status == "ACCEPTED"
    assert jobs[0].target.scope == "IN_SCOPE"


def test_prepare_generates_date_based_scan_id_when_not_given():
    clock = FakeClock(datetime(2026, 7, 29, tzinfo=timezone.utc))
    orchestrator = ScanOrchestrator(clock=clock)
    scan_id, _, _ = orchestrator.prepare(["example.com"])
    assert scan_id == "20260729-001"


def test_scan_id_sequence_increments_across_calls():
    clock = FakeClock(datetime(2026, 7, 29, tzinfo=timezone.utc))
    orchestrator = ScanOrchestrator(clock=clock)
    first_id, _, _ = orchestrator.prepare(["example.com"])
    second_id, _, _ = orchestrator.prepare(["example.org"])
    assert first_id == "20260729-001"
    assert second_id == "20260729-002"


# --------------------------------------------------------------------------------------
# ScanOrchestrator.run - sequential execution, error isolation
# --------------------------------------------------------------------------------------


def test_run_requires_scan_fn():
    orchestrator = ScanOrchestrator()
    try:
        orchestrator.run(["example.com"])
        assert False, "expected ValueError"
    except ValueError:
        pass


def test_run_isolates_one_targets_failure_from_the_rest():
    def scan_fn(target: Target) -> dict:
        if target.raw == "broken.com":
            raise RuntimeError("DNS error")
        return _completed_result("Low")

    orchestrator = ScanOrchestrator(
        scan_fn=scan_fn, clock=FakeClock(datetime(2026, 7, 29, tzinfo=timezone.utc))
    )
    report = orchestrator.run(["good.com", "broken.com"], scan_id="20260729-001")

    statuses = {entry["target"]: entry["status"] for entry in report["targets"]}
    assert statuses["good.com"] == "COMPLETED"
    assert statuses["broken.com"] == "FAILED"
    assert report["scan"]["completed"] == 1
    assert report["scan"]["failed"] == 1


def test_run_builds_full_report_shape():
    def scan_fn(target: Target) -> dict:
        return _completed_result("Critical" if target.raw == "example.com" else "Low")

    orchestrator = ScanOrchestrator(
        scan_fn=scan_fn, clock=FakeClock(datetime(2026, 7, 29, tzinfo=timezone.utc))
    )
    report = orchestrator.run(["example.com", "example.org"], scan_id="20260729-001")

    assert report["scan_id"] == "20260729-001"
    assert report["scan"]["total_targets"] == 2
    assert report["scan"]["overall_risk"] == "Critical"
    assert report["scan"]["risk_counts"]["Critical"] == 1
    assert report["scan"]["risk_counts"]["Low"] == 1
    assert len(report["targets"]) == 2
    assert report["rejected_targets"] == []


def test_run_with_all_targets_rejected_produces_empty_job_list():
    orchestrator = ScanOrchestrator(scan_fn=lambda target: {})
    report = orchestrator.run(["invalid target"])

    assert report["targets"] == []
    assert report["scan"]["rejected"] == 1
    assert report["scan"]["overall_risk"] == "Unknown"
