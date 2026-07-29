from __future__ import annotations

PRIORITY_SCORE = {"CRITICAL": 100, "HIGH": 80, "MEDIUM": 55, "LOW": 30, "INFO": 10}
IMPACT_SCORE = {"HIGH": 90, "MEDIUM": 60, "LOW": 30}
# Lower effort is a bigger bonus - an easy fix should rank above a hard one of similar
# priority/impact ("quick win" ordering).
EFFORT_BONUS = {"LOW": 90, "MEDIUM": 60, "HIGH": 20}


class RecommendationScorer:
    """Turns (priority, impact, effort) into a single 0-100 ranking score (Ders 25 item
    10). A documented heuristic, same style as core/scoring_engine.py's scores."""

    def score(self, priority: str, impact: str, effort: str) -> int:
        priority_score = PRIORITY_SCORE.get(priority, PRIORITY_SCORE["MEDIUM"])
        impact_score = IMPACT_SCORE.get(impact, IMPACT_SCORE["MEDIUM"])
        effort_bonus = EFFORT_BONUS.get(effort, EFFORT_BONUS["MEDIUM"])
        weighted = 0.5 * priority_score + 0.3 * impact_score + 0.2 * effort_bonus
        return max(0, min(100, round(weighted)))
