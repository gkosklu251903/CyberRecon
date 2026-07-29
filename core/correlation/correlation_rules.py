from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.logger import warning
from models.asset_relationship import CORRELATION_TYPES

CORRELATION_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "correlation.yaml"

DEFAULT_PRIORITY_BANDS = [
    {"max": 19, "priority": "INFO"},
    {"max": 39, "priority": "LOW"},
    {"max": 59, "priority": "MEDIUM"},
    {"max": 79, "priority": "HIGH"},
    {"max": 100, "priority": "CRITICAL"},
]


@dataclass
class CorrelationRule:
    """One entry of config/correlation.yaml's `correlation_rules` (Ders 33 item 8) - the
    weight/confidence assigned to a correlation *type*, not a condition rule like Ders 31's
    core/risk/correlation_engine.CorrelationRule. Detection logic for each type lives in
    core/correlation/correlation_engine.py; this only carries the tunable numbers."""

    id: str
    type: str
    label: str
    weight: float
    confidence: float


def load_correlation_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/correlation.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults rather than crashing -
    same resilience philosophy as core/risk/risk_factors.load_risk_config."""
    resolved_path = path or CORRELATION_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def load_rules(config: Dict[str, Any]) -> Dict[str, CorrelationRule]:
    """Returns the configured rules keyed by correlation type, so
    AssetFindingCorrelationEngine can look up "what's SAME_TECHNOLOGY's weight/confidence"
    in O(1) instead of scanning the list per detection."""
    rules: Dict[str, CorrelationRule] = {}
    for raw in config.get("correlation_rules", []):
        rule_id = str(raw.get("id", "")).strip()
        rule_type = str(raw.get("type", "")).strip()
        if not rule_id or rule_type not in CORRELATION_TYPES:
            warning(f"correlation_rules: skipping malformed correlation rule {raw!r}")
            continue
        rules[rule_type] = CorrelationRule(
            id=rule_id,
            type=rule_type,
            label=str(raw.get("label", rule_type)),
            weight=float(raw.get("weight", 0.5)),
            confidence=float(raw.get("confidence", 0.5)),
        )
    return rules


def load_dependency_pairs(config: Dict[str, Any]) -> List[Dict[str, str]]:
    pairs = []
    for raw in config.get("dependency_pairs", []):
        depends_on = raw.get("depends_on")
        requires = raw.get("requires")
        if depends_on and requires:
            pairs.append({"depends_on": depends_on, "requires": requires})
    return pairs
