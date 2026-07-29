from __future__ import annotations

from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.worker import Worker


class RetryManager:
    """Retries a transient FAILED/TIMEOUT outcome up to `max_attempts` times (Ders 30
    item 6) - a target that succeeds on attempt 2 ends up COMPLETED with no trace of
    ever having failed except `job.errors`' history. Never retries a target that's
    already COMPLETED, and never retries indefinitely - `enabled=False` or
    `max_attempts=1` both mean "try once, don't retry"."""

    def __init__(self, worker: Worker, max_attempts: int = 1, enabled: bool = True) -> None:
        self.worker = worker
        self.max_attempts = max(1, max_attempts) if enabled else 1

    def execute(self, job: ScanJob) -> None:
        for attempt in range(1, self.max_attempts + 1):
            job.attempts = attempt
            self.worker.run(job)
            if job.status == ScanJobStatus.COMPLETED:
                return
