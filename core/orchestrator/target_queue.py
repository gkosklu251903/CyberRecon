from __future__ import annotations

from collections import deque
from typing import Deque, Iterable, List, Optional

from models.target import Target


class TargetQueue:
    """FIFO intake for targets awaiting a scan (Ders 29 item 9). Deliberately just a data
    structure - ScanOrchestrator drains it sequentially for now; Ders 30's parallel
    executor will pull from the same queue instead."""

    def __init__(self, targets: Optional[Iterable[Target]] = None) -> None:
        self._queue: Deque[Target] = deque(targets or [])

    def enqueue(self, target: Target) -> None:
        self._queue.append(target)

    def dequeue(self) -> Optional[Target]:
        if not self._queue:
            return None
        return self._queue.popleft()

    def is_empty(self) -> bool:
        return not self._queue

    def __len__(self) -> int:
        return len(self._queue)

    def drain(self) -> List[Target]:
        drained = list(self._queue)
        self._queue.clear()
        return drained
