from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.target_queue import TargetQueue
from core.passive_recon.scope_manager import ScopeManager
from core.validators.target_validator import TargetValidator
from models.asset import SCOPE_IN, SCOPE_OUT
from models.target import TARGET_STATUS_ACCEPTED, TARGET_STATUS_INVALID, TARGET_STATUS_OUT_OF_SCOPE, Target

SEVERITY_RANK = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
RISK_LEVELS = ("Critical", "High", "Medium", "Low")
RejectedTarget = Dict[str, Any]


class ScanOrchestrator:
    """Ders 29's central coordinator: validates raw target strings, enforces scope,
    assigns scan/job IDs, and runs one ScanJob per surviving target (item 4). Execution
    is sequential by default - a ThreadPoolExecutor-backed `runner` is Ders 30's job;
    this class only needs a different `runner` passed in, nothing else changes."""

    def __init__(
        self,
        scan_fn: Optional[Callable[[Target], Dict[str, Any]]] = None,
        validator: Optional[TargetValidator] = None,
        scope_manager: Optional[ScopeManager] = None,
        runner: Optional[Callable[[List[ScanJob], Callable[[Target], Dict[str, Any]]], None]] = None,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self.scan_fn = scan_fn
        self.validator = validator or TargetValidator()
        # None = no scope restriction configured -> every syntactically valid target the
        # user explicitly typed is accepted. Fail-closed only kicks in once a scope is
        # actually configured (unlike Ders 28's asset-level ScopeManager, which fails
        # closed by default - forcing a whitelist before you can scan your own typed
        # target would break the tool for everyone who hasn't set one up).
        self.scope_manager = scope_manager
        self.runner = runner or self._run_sequential
        self.clock = clock
        self._run_count = 0

    def prepare(
        self, raw_targets: List[str], scan_id: Optional[str] = None
    ) -> Tuple[str, List[ScanJob], List[RejectedTarget]]:
        """Validate + scope-check every raw target, then build one ScanJob per accepted
        target (Ders 29 items 7/8/9/14). No scanning happens here - callers that want
        their own execution strategy (e.g. the CLI's thread-pooled runner) call this
        directly instead of `run()`."""
        resolved_scan_id = scan_id or self._generate_scan_id()

        queue = TargetQueue()
        rejected: List[RejectedTarget] = []

        for raw in raw_targets:
            validation = self.validator.validate(raw)
            if not validation.valid:
                rejected.append({"target": raw, "status": TARGET_STATUS_INVALID, "reason": validation.reason})
                continue

            target = Target(raw=raw, type=validation.target_type)
            if self.scope_manager is not None and not self.scope_manager.is_in_scope(target.host):
                target.status = TARGET_STATUS_OUT_OF_SCOPE
                target.scope = SCOPE_OUT
                rejected.append(
                    {
                        "target": raw,
                        "status": TARGET_STATUS_OUT_OF_SCOPE,
                        "reason": f"{target.host!r} is outside the configured scan scope",
                    }
                )
                continue

            target.status = TARGET_STATUS_ACCEPTED
            target.scope = SCOPE_IN
            queue.enqueue(target)

        jobs: List[ScanJob] = [
            ScanJob(job_id=f"{resolved_scan_id}-T{index:02d}", target=target)
            for index, target in enumerate(queue.drain(), start=1)
        ]

        return resolved_scan_id, jobs, rejected

    def run(self, raw_targets: List[str], scan_id: Optional[str] = None) -> Dict[str, Any]:
        """One-shot convenience: prepare() -> execute (sequentially by default) ->
        build_report(). Requires `scan_fn` - callers that only want prepare()'s
        validation/scope/job-ID step (e.g. to drive their own executor) can construct
        this class without one."""
        if self.scan_fn is None:
            raise ValueError("ScanOrchestrator.run() requires a scan_fn")
        resolved_scan_id, jobs, rejected = self.prepare(raw_targets, scan_id=scan_id)
        self.runner(jobs, self.scan_fn)
        return self.build_report(resolved_scan_id, jobs, rejected)

    def build_report(
        self,
        scan_id: str,
        jobs: List[ScanJob],
        rejected: List[RejectedTarget],
        mode: str = "sequential",
        workers: int = 1,
    ) -> Dict[str, Any]:
        """Aggregates every job's outcome into the multi-target summary shape (Ders 29
        items 10/11/15; Ders 30 item 12 adds `mode`/`workers`). A failed/timed-out/
        cancelled/rejected target is just another row here - it never stops the report
        from being built for everything else (item 6)."""
        completed = [job for job in jobs if job.status == ScanJobStatus.COMPLETED]
        failed = [job for job in jobs if job.status == ScanJobStatus.FAILED]
        timed_out = [job for job in jobs if job.status == ScanJobStatus.TIMEOUT]
        cancelled = [job for job in jobs if job.status == ScanJobStatus.CANCELLED]

        return {
            "scan_id": scan_id,
            "scan": {
                "mode": mode,
                "workers": workers,
                "total_targets": len(jobs) + len(rejected),
                "queued": len(jobs),
                "completed": len(completed),
                "failed": len(failed),
                "timeout": len(timed_out),
                "cancelled": len(cancelled),
                "rejected": len(rejected),
                "overall_risk": self._overall_risk(completed),
                "risk_counts": self._risk_counts(completed),
            },
            "targets": [job.to_dict() for job in jobs],
            "rejected_targets": rejected,
        }

    def _run_sequential(self, jobs: List[ScanJob], scan_fn: Callable[[Target], Dict[str, Any]]) -> None:
        for job in jobs:
            job.mark_running()
            job.attempts += 1
            start = self.clock()
            try:
                result = scan_fn(job.target)
                job.mark_completed(result)
            except Exception as exc:  # noqa: BLE001 - one target's failure must not stop the run
                job.mark_failed(str(exc))
            job.duration = round((self.clock() - start).total_seconds(), 3)

    def _generate_scan_id(self) -> str:
        self._run_count += 1
        return f"{self.clock():%Y%m%d}-{self._run_count:03d}"

    @staticmethod
    def _overall_risk(completed_jobs: List[ScanJob]) -> str:
        risks = [job.risk_level() for job in completed_jobs if job.risk_level()]
        if not risks:
            return "Unknown"
        return min(risks, key=lambda risk: SEVERITY_RANK.get(risk, len(SEVERITY_RANK)))

    @staticmethod
    def _risk_counts(completed_jobs: List[ScanJob]) -> Dict[str, int]:
        counts = {level: 0 for level in RISK_LEVELS}
        for job in completed_jobs:
            risk = job.risk_level()
            if risk in counts:
                counts[risk] += 1
        return counts
