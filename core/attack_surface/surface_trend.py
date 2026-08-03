from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.attack_surface.asset_manager import load_attack_surface_config
from core.history.snapshot_manager import JsonFileStore

DEFAULT_SURFACE_HISTORY_DIR = Path(__file__).resolve().parents[2] / "data" / "history" / "attack_surface"
SNAPSHOTS_FILE = "surface_snapshots.json"

DEFAULT_TREND_CONFIG = {
    "growth_label": "GROWTH",
    "reduction_label": "REDUCTION",
    "stable_label": "STABLE",
    "stable_threshold_percent": 5,
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class SurfaceTrend:
    """Ders 38 items 13/14: persists a scan-by-scan asset count per target (the attack
    surface equivalent of core/posture/posture_aggregator.py's score history) and
    classifies the change between the two most recent scans as growth or reduction - "19 ->
    14, Attack Surface Reduction: -26%"."""

    def __init__(self, history_dir: Optional[Path] = None, config: Optional[Dict[str, Any]] = None) -> None:
        self.history_dir = history_dir or DEFAULT_SURFACE_HISTORY_DIR
        self.store = JsonFileStore(self.history_dir / SNAPSHOTS_FILE)
        self.config = (config if config is not None else load_attack_surface_config()).get(
            "trend", DEFAULT_TREND_CONFIG
        )

    def record_snapshot(
        self, target: str, asset_count: int, timestamp: Optional[str] = None
    ) -> Dict[str, Any]:
        snapshot = {"target": target, "timestamp": timestamp or utc_now_iso(), "asset_count": asset_count}
        self.store.append(snapshot)
        return snapshot

    def get_snapshots(self, target: str) -> List[Dict[str, Any]]:
        snapshots = [entry for entry in self.store.read_all() if entry.get("target") == target]
        return sorted(snapshots, key=lambda entry: entry["timestamp"])

    def trend_for(self, target: str) -> Dict[str, Any]:
        history = self.get_snapshots(target)
        if len(history) < 2:
            return {
                "available": False,
                "previous": None,
                "current": history[-1]["asset_count"] if history else 0,
            }

        previous, current = history[-2]["asset_count"], history[-1]["asset_count"]
        delta = current - previous
        percent = round((delta / previous) * 100, 1) if previous else 0.0

        stable_threshold = self.config.get("stable_threshold_percent", 5)
        if abs(percent) < stable_threshold:
            label = self.config.get("stable_label", "STABLE")
        elif delta > 0:
            label = self.config.get("growth_label", "GROWTH")
        else:
            label = self.config.get("reduction_label", "REDUCTION")

        return {
            "available": True,
            "previous": previous,
            "current": current,
            "delta": delta,
            "percent": percent,
            "trend": label,
        }
