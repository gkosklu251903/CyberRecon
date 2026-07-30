from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PluginContext:
    """Context passed to each plugin during a scan (Ders 35 item 10) - a plugin gets this
    instead of reaching for globals. `http`/`headers`/`ports`/`findings` are the original
    (pre-Ders-35) fields kept for backward compatibility with existing plugins (e.g.
    plugins/examples/sample_plugin.py reads `context.headers` directly). `shared_results`
    is every analyzer report the scan has already collected (ScanContext.reports) - a
    plugin reads from it instead of doing its own network/DNS/etc. calls, the same
    "inspect what's already there" pattern plugins/examples/sample_plugin.py already
    follows for HTTP headers."""

    target: str
    config: Dict[str, Any] = field(default_factory=dict)
    scan_id: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
    shared_results: Dict[str, Any] = field(default_factory=dict)
    logger: Any = None
    http: Any = None
    headers: Dict[str, Any] = field(default_factory=dict)
    ports: List[Any] = field(default_factory=list)
    findings: List[Dict[str, Any]] = field(default_factory=list)
