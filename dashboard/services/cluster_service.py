"""Item 12's Cluster API service - a single, lazily-started, long-lived Ders 46
core/distributed/coordinator.Coordinator for the life of the API process.

Lazy on purpose: an API deployment that never touches /cluster/* (e.g. only ever uses
the plain Scan API) never pays for worker threads it doesn't need. The first request to
any /cluster/* route starts the configured worker pool (config/distributed.yaml's
`workers`); it stays up until dashboard/app.py's shutdown event calls `stop_cluster()`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.config_loader import load_config
from core.distributed.coordinator import Coordinator, load_distributed_config
from core.distributed.worker import WorkerNode
from models.target import Target
from scanners.scanner import Scanner

_coordinator: Optional[Coordinator] = None


def _scan_fn(target: Target) -> Dict[str, Any]:
    # A fresh Scanner per call so concurrent worker threads never share Scanner's own
    # mutable state - same rationale as the `cluster coordinator` CLI command.
    return Scanner(load_config()).scan(target.url)


def start_cluster() -> Coordinator:
    global _coordinator
    if _coordinator is not None:
        return _coordinator

    config = load_distributed_config()
    coordinator = Coordinator(config=config)
    if config.get("enabled", True):
        worker_count = config.get("workers", 4)
        max_concurrent = config.get("max_concurrent_tasks_per_worker", 1)
        heartbeat_interval = config.get("heartbeat", 10)
        for index in range(worker_count):
            coordinator.register_worker(
                WorkerNode(
                    scan_fn=_scan_fn,
                    node_id=f"worker-{index + 1}",
                    max_concurrent_tasks=max_concurrent,
                    heartbeat_interval_seconds=heartbeat_interval,
                )
            )
    _coordinator = coordinator
    return _coordinator


def get_cluster() -> Coordinator:
    return _coordinator if _coordinator is not None else start_cluster()


def stop_cluster() -> None:
    global _coordinator
    if _coordinator is not None:
        _coordinator.shutdown()
        _coordinator = None


def cluster_status() -> Dict[str, Any]:
    return get_cluster().state().to_dict()


def list_workers() -> List[Dict[str, Any]]:
    return [node.to_dict() for node in get_cluster().node_manager.list_nodes()]


def restart_worker(node_id: str) -> bool:
    """Item 12's `POST /cluster/restart-worker` - deregisters the node (stopping its
    threads) and re-registers a fresh one under the same id and capacity."""
    coordinator = get_cluster()
    existing = coordinator.node_manager.get(node_id)
    if existing is None:
        return False
    max_concurrent = existing.max_concurrent_tasks
    coordinator.deregister_worker(node_id)
    coordinator.register_worker(
        WorkerNode(scan_fn=_scan_fn, node_id=node_id, max_concurrent_tasks=max_concurrent)
    )
    return True
