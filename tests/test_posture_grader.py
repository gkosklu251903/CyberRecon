import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.posture.posture_grader import PostureGrader

CONFIG = {
    "grading": [
        {"min": 90, "grade": "A"},
        {"min": 80, "grade": "B"},
        {"min": 70, "grade": "C"},
        {"min": 60, "grade": "D"},
        {"min": 0, "grade": "F"},
    ],
    "risk_bands": [
        {"min": 80, "risk": "LOW"},
        {"min": 60, "risk": "MEDIUM"},
        {"min": 40, "risk": "HIGH"},
        {"min": 0, "risk": "CRITICAL"},
    ],
    "decision_priority_bands": [
        {"max": 49, "priority": "HIGH"},
        {"max": 70, "priority": "MEDIUM"},
        {"max": 100, "priority": "LOW"},
    ],
}


def test_grade_boundaries():
    grader = PostureGrader(config=CONFIG)

    assert grader.grade_for(100) == "A"
    assert grader.grade_for(90) == "A"
    assert grader.grade_for(89) == "B"
    assert grader.grade_for(84) == "B"
    assert grader.grade_for(70) == "C"
    assert grader.grade_for(60) == "D"
    assert grader.grade_for(59) == "F"
    assert grader.grade_for(0) == "F"


def test_risk_label_boundaries():
    grader = PostureGrader(config=CONFIG)

    assert grader.risk_for(85) == "LOW"
    assert grader.risk_for(65) == "MEDIUM"
    assert grader.risk_for(45) == "HIGH"
    assert grader.risk_for(10) == "CRITICAL"


def test_decision_priority_boundaries():
    grader = PostureGrader(config=CONFIG)

    assert grader.decision_priority_for(48) == "HIGH"
    assert grader.decision_priority_for(49) == "HIGH"
    assert grader.decision_priority_for(50) == "MEDIUM"
    assert grader.decision_priority_for(70) == "MEDIUM"
    assert grader.decision_priority_for(71) == "LOW"
    assert grader.decision_priority_for(100) == "LOW"


def test_missing_config_falls_back_to_defaults():
    grader = PostureGrader(config={})

    assert grader.grade_for(95) == "A"
    assert grader.risk_for(95) == "LOW"
    assert grader.decision_priority_for(30) == "HIGH"
