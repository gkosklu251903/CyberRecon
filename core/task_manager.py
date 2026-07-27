from __future__ import annotations

import concurrent.futures
import time
from typing import Any, Callable, Dict, List, Optional

from rich.console import Console
from rich.progress import BarColumn, MofNCompleteColumn, Progress, TextColumn, TimeElapsedColumn

from core.logger import console as logger_console
from models.target import Target
from models.task import Task, TaskStatus


class TaskManager:
    """Runs one scan task per target in parallel, with per-target retry and timeout."""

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

    def run(self, targets: List[Target]) -> List[Task]:
        tasks = [Task(id=index + 1, target=target) for index, target in enumerate(targets)]

        with Progress(
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            MofNCompleteColumn(),
            TextColumn("Targets Completed"),
            TimeElapsedColumn(),
            console=self.console,
        ) as progress:
            bar = progress.add_task("Scanning", total=len(tasks))
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
                futures = {executor.submit(self._run_task, task): task for task in tasks}
                for future in concurrent.futures.as_completed(futures):
                    future.result()
                    progress.advance(bar)

        return sorted(tasks, key=lambda task: task.id)

    def _run_task(self, task: Task) -> None:
        task.status = TaskStatus.RUNNING
        start = time.perf_counter()
        last_error: Optional[str] = None
        max_attempts = 1 + self.retries

        for attempt in range(1, max_attempts + 1):
            task.attempts = attempt
            try:
                task.result = self._execute(task.target.url)
                task.status = TaskStatus.SUCCESS
                task.duration = round(time.perf_counter() - start, 3)
                return
            except Exception as exc:  # noqa: BLE001 - isolate one target's failure from the rest
                last_error = str(exc)

        task.status = TaskStatus.FAILED
        task.error = last_error
        task.duration = round(time.perf_counter() - start, 3)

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
