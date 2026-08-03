"""Ders 46 item 7/12 - the Scheduler.

    Task -> Priority -> Available Worker -> Dispatch

TaskQueue.dequeue_next() already applies item 7's priority ordering; the Scheduler's own
job is item 12's Load Balancing question - *which* online, not-yet-full worker node
should get the next task.
"""

from __future__ import annotations

from typing import List, Optional, Set

from core.distributed.node_manager import NodeInfo, NodeManager

STRATEGY_LEAST_LOADED = "least_loaded"
STRATEGY_ROUND_ROBIN = "round_robin"

STRATEGIES = (STRATEGY_LEAST_LOADED, STRATEGY_ROUND_ROBIN)


class Scheduler(object):
    def __init__(self, node_manager: NodeManager, strategy: str = STRATEGY_LEAST_LOADED) -> None:
        self.node_manager = node_manager
        self.strategy = strategy if strategy in STRATEGIES else STRATEGY_LEAST_LOADED
        self._round_robin_index = 0

    def select_worker(self, exclude: Optional[Set[str]] = None) -> Optional[NodeInfo]:
        """Picks the next worker a task should go to, or None if nothing is available
        right now. `exclude` is item 11's "Retry -> Different Worker" - a set of node
        ids this particular task has already failed on, skipped unless they're the only
        capacity left in the cluster (retrying nowhere helps no one)."""
        candidates = [node for node in self.node_manager.online_nodes() if node.has_capacity]
        if not candidates:
            return None

        exclude = exclude or set()
        preferred = [node for node in candidates if node.node_id not in exclude]
        pool = preferred or candidates

        if self.strategy == STRATEGY_ROUND_ROBIN:
            return self._round_robin(pool)
        return self._least_loaded(pool)

    def _least_loaded(self, pool: List[NodeInfo]) -> NodeInfo:
        return min(pool, key=lambda node: node.load)

    def _round_robin(self, pool: List[NodeInfo]) -> NodeInfo:
        node = pool[self._round_robin_index % len(pool)]
        self._round_robin_index += 1
        return node
