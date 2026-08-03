from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.history.snapshot_manager import JsonFileStore
from core.history.trend_analyzer import TrendAnalyzer
from core.posture.posture_analyzer import load_posture_config
from core.posture.posture_grader import PostureGrader
from models.posture_snapshot import PostureSnapshot
from models.risk_trend import TREND_STABLE, RiskTrend
from models.security_posture import SecurityPosture

DEFAULT_POSTURE_HISTORY_DIR = Path(__file__).resolve().parents[2] / "data" / "history" / "posture"
SNAPSHOTS_FILE = "posture_snapshots.json"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class PostureAggregator:
    """Ders 34 items 12/13: combines several targets' SecurityPostures into one
    multi-target summary (Ders 29/30's world), and persists + trends a single target's
    posture across scans - the posture equivalent of core/history/history_manager.py,
    reusing its same JsonFileStore/TrendAnalyzer building blocks rather than
    reimplementing storage."""

    def __init__(self, history_dir: Optional[Path] = None, grader: Optional[PostureGrader] = None) -> None:
        self.history_dir = history_dir or DEFAULT_POSTURE_HISTORY_DIR
        self.store = JsonFileStore(self.history_dir / SNAPSHOTS_FILE)
        self.trends = TrendAnalyzer(self.history_dir)
        self.grader = grader or PostureGrader(load_posture_config())

    def aggregate(self, postures: List[SecurityPosture]) -> Dict[str, Any]:
        """Item 12's "Overall Security Posture" - averages every target's score into one
        headline number. An empty scan set has no meaningful posture at all, so it's
        reported as such rather than a fabricated 0."""
        if not postures:
            return {
                "targets": [],
                "overall": {"score": 0, "grade": "F", "risk": "CRITICAL", "targets_scored": 0},
            }

        overall_score = round(sum(posture.score for posture in postures) / len(postures))
        return {
            "targets": [posture.to_dict() for posture in postures],
            "overall": {
                "score": overall_score,
                "grade": self.grader.grade_for(overall_score),
                "risk": self.grader.risk_for(overall_score),
                "targets_scored": len(postures),
            },
        }

    def aggregate_scores(self, entries: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Same aggregation as `aggregate()`, for callers that only have each target's
        already-serialized `security_posture` dict (score/grade), not the SecurityPosture
        object itself - e.g. core/cli.py's multi-target path, which builds each target's
        full report independently and only needs the headline numbers back here."""
        if not entries:
            return {
                "targets": [],
                "overall": {"score": 0, "grade": "F", "risk": "CRITICAL", "targets_scored": 0},
            }

        overall_score = round(sum(entry["score"] for entry in entries) / len(entries))
        return {
            "targets": entries,
            "overall": {
                "score": overall_score,
                "grade": self.grader.grade_for(overall_score),
                "risk": self.grader.risk_for(overall_score),
                "targets_scored": len(entries),
            },
        }

    def record_snapshot(
        self, scan_id: str, target: str, score: int, grade: str, timestamp: Optional[str] = None
    ) -> PostureSnapshot:
        snapshot = PostureSnapshot(
            scan_id=scan_id,
            target=target,
            timestamp=timestamp or utc_now_iso(),
            score=score,
            grade=grade,
        )
        self.store.append(snapshot.to_dict())
        return snapshot

    def get_snapshots(self, target: str) -> List[PostureSnapshot]:
        snapshots = [
            PostureSnapshot.from_dict(entry)
            for entry in self.store.read_all()
            if entry.get("target") == target
        ]
        return sorted(snapshots, key=lambda snapshot: snapshot.timestamp)

    def posture_trend(self, target: str) -> RiskTrend:
        """Item 13's "Posture Trend" - reuses Ders 32's TrendAnalyzer classification math,
        but *not* its analyze()/cache: a risk score rising is DEGRADING, a posture score
        rising is IMPROVING - the two are inverted. Passing the score history in reverse
        makes TrendAnalyzer.classify_series treat "posture went up" the same way it'd
        treat "risk went down", without duplicating its threshold logic or caching a
        second, inverted copy of the same numbers TrendAnalyzer's own trends.json already
        wants to store for Ders 32's risk trend."""
        history = [snapshot.score for snapshot in self.get_snapshots(target)]
        if not history:
            return RiskTrend(target=target, current_score=0, history=[])

        current_score = history[-1]
        previous_score = history[-2] if len(history) >= 2 else None
        delta = self.trends.compute_delta(previous_score, current_score)
        trend = self.trends.classify_series(list(reversed(history))) if len(history) >= 2 else TREND_STABLE

        return RiskTrend(
            target=target,
            current_score=current_score,
            previous_score=previous_score,
            delta=delta,
            trend=trend,
            history=history,
        )
