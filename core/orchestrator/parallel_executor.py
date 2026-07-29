from __future__ import annotations

import concurrent.futures
from typing import Callable, List, Optional

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from core.logger import console as logger_console
from core.orchestrator.result_collector import ResultCollector
from core.orchestrator.retry_manager import RetryManager
from core.orchestrator.scan_job import ScanJob

OnJobComplete = Callable[[ScanJob], None]


class ParallelExecutor:
    """Runs a batch of ScanJobs across a bounded thread pool (Ders 30 items 1/2):

        Target list -> ThreadPoolExecutor -> Worker pool -> parallel scan

    Each worker thread runs one job through `retry_manager` (Worker + retry, item 3/6)
    and reports the finished job into the shared, thread-safe `result_collector`
    (item 7) - the collector is written to *from inside worker threads*, which is
    exactly why it needs its own lock rather than relying on the main thread's
    `as_completed()` loop to serialize things for it.
    """

    def __init__(
        self,
        retry_manager: RetryManager,
        max_workers: int = 5,
        result_collector: Optional[ResultCollector] = None,
        console: Optional[Console] = None,
        show_progress: bool = True,
        on_job_complete: Optional[OnJobComplete] = None,
    ) -> None:
        self.retry_manager = retry_manager
        self.max_workers = max(1, max_workers)
        self.result_collector = result_collector or ResultCollector()
        self.console = console or logger_console
        self.show_progress = show_progress
        self.on_job_complete = on_job_complete

    def run(self, jobs: List[ScanJob]) -> List[ScanJob]:
        if not jobs:
            return []

        if self.show_progress:
            with Progress(
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                MofNCompleteColumn(),
                TextColumn("Targets Completed"),
                TimeElapsedColumn(),
                console=self.console,
            ) as progress:
                bar = progress.add_task("Scanning", total=len(jobs))
                self._run_pool(jobs, on_each_done=lambda: progress.advance(bar))
        else:
            self._run_pool(jobs, on_each_done=None)

        return self.result_collector.snapshot()

    def _run_pool(self, jobs: List[ScanJob], on_each_done: Optional[Callable[[], None]]) -> None:
        def _execute(job: ScanJob) -> ScanJob:
            self.retry_manager.execute(job)
            self.result_collector.submit(job)
            if self.on_job_complete is not None:
                self.on_job_complete(job)
            return job

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(_execute, job) for job in jobs]
            for future in concurrent.futures.as_completed(futures):
                future.result()
                if on_each_done is not None:
                    on_each_done()
