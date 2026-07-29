from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Callable, Dict, Optional

from core.orchestrator.scan_job import ScanJob
from models.target import Target


class Worker:
    """Runs one ScanJob's target through `scan_fn` a single time (Ders 30 item 3) - no
    retry logic here (that's RetryManager's job), just: run it, respect the timeout, and
    record whatever happened directly on the job. Never raises - a scan_fn exception or
    a timeout becomes a FAILED/TIMEOUT job status, not a propagated exception, so one
    worker's problem can never take down the thread pool around it (item 5)."""

    def __init__(self, scan_fn: Callable[[Target], Dict[str, Any]], timeout: Optional[float] = None) -> None:
        self.scan_fn = scan_fn
        self.timeout = timeout

    def run(self, job: ScanJob) -> None:
        job.mark_running()
        start = time.perf_counter()
        try:
            result = self._execute(job.target)
            job.mark_completed(result)
        except TimeoutError as exc:
            job.mark_timeout(str(exc))
        except Exception as exc:  # noqa: BLE001 - isolate this target's failure from the rest
            job.mark_failed(str(exc))
        job.duration = round(time.perf_counter() - start, 3)

    def _execute(self, target: Target) -> Dict[str, Any]:
        if not self.timeout:
            return self.scan_fn(target)

        # A blocking scan_fn call can't be cancelled once started, but running it in its
        # own single-worker executor lets us stop *waiting* on it at the deadline - the
        # same soft-timeout trick used elsewhere in this codebase for one-off calls.
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(self.scan_fn, target)
            try:
                return future.result(timeout=self.timeout)
            except concurrent.futures.TimeoutError as exc:
                raise TimeoutError(f"Target exceeded {self.timeout}s timeout") from exc
        finally:
            executor.shutdown(wait=False)
