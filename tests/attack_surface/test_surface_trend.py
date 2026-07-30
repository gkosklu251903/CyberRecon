import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.surface_trend import SurfaceTrend

CONFIG = {
    "trend": {
        "growth_label": "GROWTH",
        "reduction_label": "REDUCTION",
        "stable_label": "STABLE",
        "stable_threshold_percent": 5,
    }
}


def test_first_scan_has_no_trend_yet(tmp_path):
    trend = SurfaceTrend(history_dir=tmp_path, config=CONFIG)
    trend.record_snapshot("example.com", 12)

    result = trend.trend_for("example.com")

    assert result["available"] is False
    assert result["current"] == 12


def test_growth_between_two_scans(tmp_path):
    """Ders 38 item 14's worked example: 12 -> 19 assets is a +58% Attack Surface Growth."""
    trend = SurfaceTrend(history_dir=tmp_path, config=CONFIG)
    trend.record_snapshot("example.com", 12, timestamp="2026-01-01T00:00:00Z")
    trend.record_snapshot("example.com", 19, timestamp="2026-01-02T00:00:00Z")

    result = trend.trend_for("example.com")

    assert result["available"] is True
    assert result["previous"] == 12
    assert result["current"] == 19
    assert result["delta"] == 7
    assert result["trend"] == "GROWTH"


def test_reduction_between_two_scans(tmp_path):
    trend = SurfaceTrend(history_dir=tmp_path, config=CONFIG)
    trend.record_snapshot("example.com", 19, timestamp="2026-01-01T00:00:00Z")
    trend.record_snapshot("example.com", 14, timestamp="2026-01-02T00:00:00Z")

    result = trend.trend_for("example.com")

    assert result["trend"] == "REDUCTION"
    assert result["percent"] < 0


def test_small_change_is_stable(tmp_path):
    trend = SurfaceTrend(history_dir=tmp_path, config=CONFIG)
    trend.record_snapshot("example.com", 100, timestamp="2026-01-01T00:00:00Z")
    trend.record_snapshot("example.com", 102, timestamp="2026-01-02T00:00:00Z")

    result = trend.trend_for("example.com")

    assert result["trend"] == "STABLE"


def test_snapshots_are_scoped_per_target(tmp_path):
    trend = SurfaceTrend(history_dir=tmp_path, config=CONFIG)
    trend.record_snapshot("a.com", 5)
    trend.record_snapshot("b.com", 50)

    assert len(trend.get_snapshots("a.com")) == 1
    assert len(trend.get_snapshots("b.com")) == 1
