from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict

BEFORE_SCAN = "scan.before"
AFTER_SCAN = "scan.after"
BEFORE_ANALYZER = "analyzer.before"
AFTER_ANALYZER = "analyzer.after"
ANALYZER_ERROR = "analyzer.error"
SECRET_FOUND = "secret.found"
BEFORE_REPORT = "report.before"
AFTER_REPORT = "report.after"


@dataclass
class Event:
    """A single event published on the scan EventBus."""

    name: str
    payload: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)
