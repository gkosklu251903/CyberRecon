from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Callable, Dict, List, Optional

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from core.logger import console as logger_console
from core.orchestrator.scan_job import ScanJob


class TaskManager:
    """Runs one ScanJob per target in parallel, with per-job retry and timeout. Mutates
    each ScanJob in place (status/attempts/duration/result/error) - this is the
    executor a ScanOrchestrator `runner` plugs in for real throughput; Ders 30 formalizes
    this same ThreadPoolExecutor approach as the orchestrator's default."""

    def __init__(
        self,
        scan_fn: Callable[[str], Dict[str, Any]],
        threads: int = 10,
        retries: int = 3,
        timeout: Optional[float] = None,
        console: Optional[Console] = None,
    ) -> None:
        self.scan_fn = scan_fn
        self.threads = max(1, threads)
        self.retries = max(0, retries)
        self.timeout = timeout
        self.console = console or logger_console

    def run(self, jobs: List[ScanJob]) -> List[ScanJob]:
        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TextColumn("Targets Completed"),
            TimeElapsedColumn(),
            console=self.console,
        ) as progress:
            bar = progress.add_task("Scanning", total=len(jobs))
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self._run_job, job): job for job in jobs}
                for future in concurrent.futures.as_completed(futures):
                    future.result()
                    progress.advance(bar)

        return jobs

    def _run_job(self, job: ScanJob) -> None:
        job.mark_running()
        start = time.perf_counter()
        last_error: Optional[str] = None
        max_attempts = 1 + self.retries

        for attempt in range(1, max_attempts + 1):
            job.attempts = attempt
            try:
                result = self._execute(job.target.url)
                job.mark_completed(result)
                job.duration = round(time.perf_counter() - start, 3)
                return
            except Exception as exc:  # noqa: BLE001 - isolate one target's failure from the rest
                last_error = str(exc)
                if attempt < max_attempts:
                    # The final attempt's error is recorded once by mark_failed() below.
                    job.errors.append(last_error)

        job.mark_failed(last_error or "unknown error")
        job.duration = round(time.perf_counter() - start, 3)

    def _execute(self, target_url: str) -> Dict[str, Any]:
        if not self.timeout:
            return self.scan_fn(target_url)

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        try:
            future = executor.submit(self.scan_fn, target_url)
            try:
                return future.result(timeout=self.timeout)
            except concurrent.futures.TimeoutError as exc:
                raise TimeoutError(f"Task exceeded {self.timeout}s timeout") from exc
        finally:
            executor.shutdown(wait=False)
