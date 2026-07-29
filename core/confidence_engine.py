from __future__ import annotations

from typing import Optional

CONFLICT_PENALTY = 30
MIN_SCORE = 10


class ConfidenceEngine:
    """Turns detection evidence into a 0-100 confidence score/label, and dampens that
    score when two analyzers disagree on the same fact (false-positive reduction)."""

    def score_technology(self, evidence_count: int, confirmed: bool) -> int:
        score = 60 + 10 * evidence_count
        if confirmed:
            score += 15
        return min(score, 99)

    def label_for_score(self, score: int) -> str:
        if score >= 90:
            return "Very High"
        if score >= 75:
            return "High"
        if score >= 50:
            return "Medium"
        return "Low"

    @staticmethod
    def label_for_ratio(score: float) -> str:
        """Same bucketing as label_for_score, but for the 0-1 confidence scale used by
        core/mitre_engine.py, core/owasp_engine.py, and core/recommendation_engine.py."""
        if score >= 0.90:
            return "Very High"
        if score >= 0.75:
            return "High"
        if score >= 0.50:
            return "Medium"
        return "Low"

    def detect_conflict(self, value_a: Optional[str], value_b: Optional[str]) -> bool:
        if not value_a or not value_b:
            return False
        a, b = value_a.strip().lower(), value_b.strip().lower()
        return a not in b and b not in a

    def apply_false_positive_reduction(self, score: int, conflict: bool) -> int:
        if not conflict:
            return score
        return max(MIN_SCORE, score - CONFLICT_PENALTY)
