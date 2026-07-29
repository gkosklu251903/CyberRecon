from __future__ import annotations

import threading
from typing import List

from core.orchestrator.scan_job import ScanJob


class ResultCollector:
    """Thread-safe sink that worker threads report their finished ScanJob into (Ders 30
    item 7). Uses an explicit lock rather than leaning on CPython's GIL making
    `list.append` atomic - the contract should hold regardless of interpreter, and it's
    the only piece of state genuinely shared *across* threads in this engine (each
    ScanJob itself is only ever touched by the one worker thread running it)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: List[ScanJob] = []

    def submit(self, job: ScanJob) -> None:
        with self._lock:
            self._jobs.append(job)

    def snapshot(self) -> List[ScanJob]:
        with self._lock:
            return list(self._jobs)

    def count(self) -> int:
        with self._lock:
            return len(self._jobs)
