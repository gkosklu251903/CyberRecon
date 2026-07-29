import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.history.trend_analyzer import TrendAnalyzer


def test_compute_delta_none_when_no_previous_score():
    analyzer = TrendAnalyzer()
    assert analyzer.compute_delta(None, 70) is None


def test_compute_delta_is_current_minus_previous():
    analyzer = TrendAnalyzer()
    assert analyzer.compute_delta(78, 61) == -17
    assert analyzer.compute_delta(45, 72) == 27


def test_classify_delta_improving_when_score_drops_enough():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_delta(-17) == "IMPROVING"


def test_classify_delta_degrading_when_score_rises_enough():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_delta(27) == "DEGRADING"


def test_classify_delta_stable_when_unchanged():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_delta(0) == "STABLE"


def test_classify_delta_stable_within_noise_threshold():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_delta(2) == "STABLE"
    assert analyzer.classify_delta(-2) == "STABLE"


def test_classify_series_three_point_improving_example():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_series([90, 70, 55]) == "IMPROVING"


def test_classify_series_three_point_degrading_example():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_series([40, 62, 81]) == "DEGRADING"


def test_classify_series_single_point_is_stable():
    analyzer = TrendAnalyzer()
    assert analyzer.classify_series([50]) == "STABLE"


def test_analyze_single_scan_has_no_previous_or_delta(tmp_path):
    analyzer = TrendAnalyzer(history_dir=tmp_path)
    trend = analyzer.analyze("example.com", [60])

    assert trend.previous_score is None
    assert trend.delta is None
    assert trend.trend == "STABLE"
    assert trend.current_score == 60


def test_analyze_two_scans_computes_delta_and_trend(tmp_path):
    analyzer = TrendAnalyzer(history_dir=tmp_path)
    trend = analyzer.analyze("example.com", [78, 61])

    assert trend.previous_score == 78
    assert trend.current_score == 61
    assert trend.delta == -17
    assert trend.trend == "IMPROVING"


def test_analyze_caches_latest_trend_per_target(tmp_path):
    analyzer = TrendAnalyzer(history_dir=tmp_path)
    analyzer.analyze("example.com", [78, 61])

    cached = analyzer.get_cached("example.com")
    assert cached is not None
    assert cached["current_score"] == 61


def test_analyze_overwrites_previous_cache_for_same_target(tmp_path):
    analyzer = TrendAnalyzer(history_dir=tmp_path)
    analyzer.analyze("example.com", [78, 61])
    analyzer.analyze("example.com", [78, 61, 45])

    cached = analyzer.get_cached("example.com")
    assert cached["current_score"] == 45
    assert cached["previous_score"] == 61


def test_get_cached_returns_none_for_unknown_target(tmp_path):
    analyzer = TrendAnalyzer(history_dir=tmp_path)
    assert analyzer.get_cached("unknown.com") is None
