import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.decision.priority_engine import PriorityEngine


def test_default_thresholds_match_ders_43_item_8():
    engine = PriorityEngine()
    assert engine.priority_for(95) == "CRITICAL"
    assert engine.priority_for(90) == "CRITICAL"
    assert engine.priority_for(80) == "HIGH"
    assert engine.priority_for(60) == "MEDIUM"
    assert engine.priority_for(30) == "LOW"
    assert engine.priority_for(10) == "INFO"
    assert engine.priority_for(0) == "INFO"


def test_thresholds_are_configurable():
    engine = PriorityEngine(
        {"thresholds": [{"min": 50, "priority": "CRITICAL"}, {"min": 0, "priority": "INFO"}]}
    )
    assert engine.priority_for(50) == "CRITICAL"
    assert engine.priority_for(49) == "INFO"
