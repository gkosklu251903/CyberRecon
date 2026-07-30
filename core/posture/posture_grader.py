from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.posture.posture_analyzer import load_posture_config

DEFAULT_GRADING = [
    {"min": 90, "grade": "A"},
    {"min": 80, "grade": "B"},
    {"min": 70, "grade": "C"},
    {"min": 60, "grade": "D"},
    {"min": 0, "grade": "F"},
]

DEFAULT_RISK_BANDS = [
    {"min": 80, "risk": "LOW"},
    {"min": 60, "risk": "MEDIUM"},
    {"min": 40, "risk": "HIGH"},
    {"min": 0, "risk": "CRITICAL"},
]

DEFAULT_DECISION_PRIORITY_BANDS = [
    {"max": 49, "priority": "HIGH"},
    {"max": 70, "priority": "MEDIUM"},
    {"max": 100, "priority": "LOW"},
]


class PostureGrader:
    """Ders 34 items 2/11/14: translates a 0-100 posture score into the letter grade,
    risk label, and decision-engine priority a report/dashboard actually shows a user -
    every threshold configurable via config/posture.yaml, none hardcoded."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_posture_config()
        self.grading: List[Dict[str, Any]] = self.config.get("grading", DEFAULT_GRADING)
        self.risk_bands: List[Dict[str, Any]] = self.config.get("risk_bands", DEFAULT_RISK_BANDS)
        self.decision_priority_bands: List[Dict[str, Any]] = self.config.get(
            "decision_priority_bands", DEFAULT_DECISION_PRIORITY_BANDS
        )

    def grade_for(self, score: int) -> str:
        for band in sorted(self.grading, key=lambda b: b["min"], reverse=True):
            if score >= band["min"]:
                return band["grade"]
        return "F"

    def risk_for(self, score: int) -> str:
        for band in sorted(self.risk_bands, key=lambda b: b["min"], reverse=True):
            if score >= band["min"]:
                return band["risk"]
        return "CRITICAL"

    def decision_priority_for(self, score: int) -> str:
        for band in self.decision_priority_bands:
            if score <= band["max"]:
                return band["priority"]
        return self.decision_priority_bands[-1]["priority"]
