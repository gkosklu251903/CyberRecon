from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from models.correlation_result import CorrelationResult
from models.finding_lifecycle import (
    STATUS_ACTIVE,
    STATUS_NEW,
    STATUS_PERSISTENT,
    STATUS_RESOLVED,
    FindingLifecycle,
)

POSTURE_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "posture.yaml"

DEFAULT_SEVERITY_WEIGHT = {"Critical": 100, "High": 60, "Medium": 30, "Low": 10, "Info": 2}
SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low", "Info")


def load_posture_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/posture.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults - same resilience
    philosophy as core/risk/risk_factors.load_risk_config."""
    resolved_path = path or POSTURE_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


class PostureAnalyzer:
    """Ders 34's feature-extraction layer: turns raw findings/lifecycles/correlation/
    exposure data into the plain numbers core/posture/posture_scorer.PostureScorer
    combines. No weighting/combination decisions here - that's the scorer's job; this
    only measures what's actually in the scan."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_posture_config()
        self.severity_weight: Dict[str, float] = self.config.get("severity_weight", DEFAULT_SEVERITY_WEIGHT)
        self.critical_impact_config = self.config.get(
            "critical_impact", {"critical_weight": 1.0, "high_weight": 0.4, "saturation": 3}
        )
        self.exposure_safety_ratio: Dict[str, float] = self.config.get(
            "exposure_safety_ratio", {"INTERNET": 0.3, "INTERNAL": 0.9, "UNKNOWN": 0.6}
        )
        self.attack_surface_scale = self.config.get("attack_surface_scale", 20)
        self.trend_percent: Dict[str, int] = self.config.get(
            "trend_percent", {"IMPROVING": 100, "STABLE": 60, "DEGRADING": 20}
        )
        self.category_map: Dict[str, List[str]] = self.config.get("categories", {})

    def severity_counts(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {level: 0 for level in SEVERITY_LEVELS}
        for finding in findings:
            severity = finding.get("severity")
            if severity in counts:
                counts[severity] += 1
        return counts

    def weighted_severity_ratio(self, findings: List[Dict[str, Any]]) -> float:
        """Item 3's "risk distribution" as a single 0-1 ratio - the average severity
        weight across every finding, normalized to the worst possible weight (all
        Critical). No findings at all is the honest best case: ratio 0."""
        if not findings:
            return 0.0
        max_weight = max(self.severity_weight.values()) or 1
        total = sum(self.severity_weight.get(finding.get("severity"), 0) for finding in findings)
        return min(1.0, total / (len(findings) * max_weight))

    def critical_impact_ratio(self, findings: List[Dict[str, Any]]) -> float:
        """Item 4: a handful of Critical/High findings should saturate this to 1.0
        (fully bad) regardless of how many Low/Info findings sit alongside them - the
        severity-weighted *count*, not the distribution average, is what matters here."""
        critical_weight = self.critical_impact_config.get("critical_weight", 1.0)
        high_weight = self.critical_impact_config.get("high_weight", 0.4)
        saturation = self.critical_impact_config.get("saturation", 3) or 1

        weighted_count = sum(
            (
                critical_weight
                if finding.get("severity") == "Critical"
                else high_weight if finding.get("severity") == "High" else 0
            )
            for finding in findings
        )
        return min(1.0, weighted_count / saturation)

    def persistence_stats(
        self, findings: List[Dict[str, Any]], lifecycle_by_title: Dict[str, FindingLifecycle]
    ) -> Tuple[float, Dict[str, int]]:
        """Item 5: findings that keep coming back hurt more, and hurt more still if
        they're severe - `penalty_ratio` weighs persistent/active findings' severity
        against the whole set's severity, not just a raw persistent/total count."""
        lifecycle_counts = {"new": 0, "persistent": 0, "resolved": 0}
        total_weight = 0.0
        persistent_weight = 0.0

        for finding in findings:
            weight = self.severity_weight.get(finding.get("severity"), 0)
            total_weight += weight
            lifecycle = lifecycle_by_title.get(finding.get("title"))
            if lifecycle is None or lifecycle.status == STATUS_NEW:
                lifecycle_counts["new"] += 1
            elif lifecycle.status in (STATUS_ACTIVE, STATUS_PERSISTENT):
                lifecycle_counts["persistent"] += 1
                persistent_weight += weight
            elif lifecycle.status == STATUS_RESOLVED:
                lifecycle_counts["resolved"] += 1

        # Resolved findings that no longer appear in `findings` still count toward the
        # "resolved" bucket (item 11's JSON keeps a `resolved` count) even though they
        # contribute no severity weight - there's nothing current to weigh them against.
        for lifecycle in lifecycle_by_title.values():
            if lifecycle.status == STATUS_RESOLVED and lifecycle.title not in {
                f.get("title") for f in findings
            }:
                lifecycle_counts["resolved"] += 1

        penalty_ratio = (persistent_weight / total_weight) if total_weight else 0.0
        return penalty_ratio, lifecycle_counts

    def exposure_ratio(self, exposure: str, attack_surface_size: int) -> float:
        """Item 7: how unsafe the attack surface is, as a 0-1 ratio (1.0 = worst). Starts
        from the exposure classification's baseline, then a larger surface pushes it
        further toward the worst case."""
        safety = self.exposure_safety_ratio.get(exposure, self.exposure_safety_ratio.get("UNKNOWN", 0.6))
        size_ratio = (
            min(1.0, attack_surface_size / self.attack_surface_scale) if self.attack_surface_scale else 0.0
        )
        base_unsafe_ratio = 1.0 - safety
        return min(1.0, base_unsafe_ratio + (1.0 - base_unsafe_ratio) * size_ratio * 0.5)

    def correlation_ratio(self, correlation_results: List[CorrelationResult]) -> float:
        """Item 8: strongly correlated findings compound risk more than isolated ones -
        averages Ders 33's per-asset correlation_score (already 0-100) across every asset
        this scan touched."""
        if not correlation_results:
            return 0.0
        average_score = sum(result.correlation_score for result in correlation_results) / len(
            correlation_results
        )
        return min(1.0, average_score / 100)

    def trend_percent_for(self, trend: Optional[str]) -> int:
        return self.trend_percent.get(trend or "STABLE", self.trend_percent.get("STABLE", 60))

    def category_health(self, findings: List[Dict[str, Any]]) -> Dict[str, int]:
        """Item 10's finding-category-driven posture categories (Configuration/
        Authentication/Technology/Exposure) - 100 minus the average severity weight of
        findings in that bucket. A category with no findings defaults to a clean 100,
        not a fabricated bad score."""
        health: Dict[str, int] = {}
        for category_name, finding_categories in self.category_map.items():
            bucket = [f for f in findings if f.get("category") in finding_categories]
            if not bucket:
                health[category_name] = 100
                continue
            average_weight = sum(self.severity_weight.get(f.get("severity"), 0) for f in bucket) / len(bucket)
            health[category_name] = max(0, round(100 - average_weight))
        return health
