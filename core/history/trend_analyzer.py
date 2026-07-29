from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from core.history.snapshot_manager import DEFAULT_HISTORY_DIR, JsonFileStore
from models.risk_trend import TREND_DEGRADING, TREND_IMPROVING, TREND_STABLE, RiskTrend

TRENDS_FILE = "trends.json"

# A delta inside this band is noise, not a real change (Ders 32 item 2's "Risk: 60 -> 60
# = STABLE" example) - two scans a few points apart from normal analyzer variance
# shouldn't read as "the target got riskier."
STABLE_THRESHOLD = 3


class TrendAnalyzer:
    """Turns a target's risk-score history into a delta + IMPROVING/STABLE/DEGRADING
    classification (Ders 32 items 2/8/9), and caches the latest verdict per target in
    trends.json so a dashboard can read it without recomputing from every scan."""

    def __init__(self, history_dir: Optional[Path] = None) -> None:
        self.history_dir = history_dir or DEFAULT_HISTORY_DIR
        self.store = JsonFileStore(self.history_dir / TRENDS_FILE)

    def compute_delta(self, previous_score: Optional[int], current_score: int) -> Optional[int]:
        if previous_score is None:
            return None
        return current_score - previous_score

    def classify_delta(self, delta: Optional[int]) -> str:
        if delta is None:
            return TREND_STABLE
        if delta <= -STABLE_THRESHOLD:
            return TREND_IMPROVING
        if delta >= STABLE_THRESHOLD:
            return TREND_DEGRADING
        return TREND_STABLE

    def classify_series(self, scores: List[int]) -> str:
        """Ders 32 item 9's multi-point classification - compares the first and last
        score in the window rather than fitting a real trend line, which is enough to
        match both of the ders's worked examples (90->70->55 and 40->62->81) without
        overclaiming statistical rigor this isn't doing."""
        if len(scores) < 2:
            return TREND_STABLE
        return self.classify_delta(scores[-1] - scores[0])

    def analyze(self, target: str, history: List[int]) -> RiskTrend:
        if not history:
            return RiskTrend(target=target, current_score=0, history=[])

        current_score = history[-1]
        previous_score = history[-2] if len(history) >= 2 else None
        delta = self.compute_delta(previous_score, current_score)
        trend = self.classify_series(history) if len(history) >= 2 else TREND_STABLE

        risk_trend = RiskTrend(
            target=target,
            current_score=current_score,
            previous_score=previous_score,
            delta=delta,
            trend=trend,
            history=history,
        )
        self._cache(risk_trend)
        return risk_trend

    def _cache(self, risk_trend: RiskTrend) -> None:
        cached = self.store.read_all()
        cached = [entry for entry in cached if entry.get("target") != risk_trend.target]
        cached.append(risk_trend.to_dict())
        self.store.write_all(cached)

    def get_cached(self, target: str) -> Optional[Dict[str, Any]]:
        for entry in self.store.read_all():
            if entry.get("target") == target:
                return entry
        return None
