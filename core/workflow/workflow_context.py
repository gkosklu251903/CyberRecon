"""Ders 44 item 3 - Workflow Context.

Every step function reads its inputs from, and writes its outputs onto, one shared
WorkflowContext instead of a growing positional-argument list - the same "bundle
everything once" rationale Ders 43's DecisionContext already established.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class WorkflowContext(object):
    """Item 3's WorkflowContext model."""

    target: str
    assets: List[Any] = field(default_factory=list)
    evidence: List[Any] = field(default_factory=list)
    vulnerabilities: List[Any] = field(default_factory=list)
    secrets: List[Any] = field(default_factory=list)
    privilege_indicators: List[Any] = field(default_factory=list)
    decisions: List[Any] = field(default_factory=list)
    reports: Dict[str, str] = field(default_factory=dict)
    configuration: Dict[str, Any] = field(default_factory=dict)
    # Transient, non-checkpointed working data a step needs to hand the next step
    # (the raw Scanner.scan() result, the built AttackSurface object, the resolved
    # Target, ...). Never persisted verbatim to the checkpoint file (workflow_manager.py
    # persists only the JSON-safe subset it explicitly knows how to serialize) - a step
    # that needs something back after a resume must put a plain dict/primitive here, or
    # rebuild it cheaply from `scan_result` (see workflow_executor.py's recon step).
    metadata: Dict[str, Any] = field(default_factory=dict)
