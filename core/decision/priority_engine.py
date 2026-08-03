"""Ders 43 item 8 - Priority Mapping.

    90-100 -> CRITICAL
    75-89  -> HIGH
    50-74  -> MEDIUM
    25-49  -> LOW
    0-24   -> INFO

Thresholds are config-driven (item 8's explicit requirement), never hardcoded - the
default table above is only what `config/decision.yaml`'s `thresholds` list ships as its
default values.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from models.decision import PRIORITY_INFO

DEFAULT_THRESHOLDS: List[Dict[str, Any]] = [
    {"min": 90, "priority": "CRITICAL"},
    {"min": 75, "priority": "HIGH"},
    {"min": 50, "priority": "MEDIUM"},
    {"min": 25, "priority": "LOW"},
    {"min": 0, "priority": "INFO"},
]


class PriorityEngine(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        thresholds = self.config.get("thresholds") or DEFAULT_THRESHOLDS
        # Highest `min` first, so the first band a score clears wins.
        self.thresholds = sorted(thresholds, key=lambda band: band["min"], reverse=True)

    def priority_for(self, score: float) -> str:
        for band in self.thresholds:
            if score >= band["min"]:
                return band["priority"]
        return PRIORITY_INFO
