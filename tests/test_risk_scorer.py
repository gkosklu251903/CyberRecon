import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.risk.risk_factors import RiskFactorCalculator
from core.risk.risk_scorer import RiskScorer

CONFIG = {
    "weights": {"severity": 30, "confidence": 20, "exposure": 15, "asset_criticality": 15, "correlation": 20},
    "severity_points": {"Critical": 30, "High": 24, "Medium": 16, "Low": 8, "Info": 2},
    "exposure_points": {"INTERNET": 15, "INTERNAL": 5, "UNKNOWN": 10},
    "asset_criticality": {"AuthSession": "CRITICAL", "Header": "LOW"},
    "asset_criticality_points": {"CRITICAL": 15, "HIGH": 11, "MEDIUM": 7, "LOW": 3},
    "score_bands": [
        {"max": 19, "priority": "INFO"},
        {"max": 39, "priority": "LOW"},
        {"max": 59, "priority": "MEDIUM"},
        {"max": 79, "priority": "HIGH"},
        {"max": 100, "priority": "CRITICAL"},
    ],
}


def _scorer() -> RiskScorer:
    return RiskScorer(config=CONFIG, factor_calculator=RiskFactorCalculator(CONFIG))


def test_high_everything_scores_critical():
    finding = {"severity": "Critical", "confidence": 95, "category": "AuthSession"}
    risk = _scorer().score(finding, exposure="INTERNET", correlation_points=20, correlation_reasons=["x"])

    assert risk.score == 30 + 19 + 15 + 15 + 20
    assert risk.priority == "CRITICAL"


def test_low_everything_scores_info():
    finding = {"severity": "Info", "confidence": 10, "category": "Header"}
    risk = _scorer().score(finding, exposure="UNKNOWN", correlation_points=0, correlation_reasons=[])

    assert risk.score == 2 + 2 + 10 + 3 + 0
    assert risk.priority == "INFO"


def test_priority_band_boundaries():
    scorer = _scorer()
    assert scorer._priority_for(19) == "INFO"
    assert scorer._priority_for(20) == "LOW"
    assert scorer._priority_for(59) == "MEDIUM"
    assert scorer._priority_for(60) == "HIGH"
    assert scorer._priority_for(80) == "CRITICAL"
    assert scorer._priority_for(100) == "CRITICAL"


def test_breakdown_sums_to_total_score():
    finding = {"severity": "High", "confidence": 75, "category": "AuthSession"}
    risk = _scorer().score(finding, exposure="INTERNET", correlation_points=12, correlation_reasons=["y"])

    assert sum(factor.points for factor in risk.factors) == risk.score
    assert risk.to_dict()["max_score"] == 100


def test_explanation_only_lists_contributing_factors():
    finding = {"severity": "Critical", "confidence": 95, "category": "AuthSession"}
    risk = _scorer().score(finding, exposure="INTERNET", correlation_points=0, correlation_reasons=[])

    assert any("Critical severity" in line for line in risk.explanation)
    assert not any("No correlated findings" in line for line in risk.explanation)


def test_correlation_reason_appears_in_correlation_factor_label():
    finding = {"severity": "Medium", "confidence": 70, "category": "API"}
    risk = _scorer().score(
        finding,
        exposure="INTERNET",
        correlation_points=20,
        correlation_reasons=["a public API with auth issues"],
    )

    correlation_factor = next(f for f in risk.factors if f.name == "correlation")
    assert "a public API with auth issues" in correlation_factor.label
    assert any("Correlated with" in line for line in risk.explanation)


def test_missing_confidence_defaults_to_seventy():
    finding = {"severity": "Medium", "category": "Header"}
    risk = _scorer().score(finding, exposure="UNKNOWN", correlation_points=0, correlation_reasons=[])

    confidence_factor = next(f for f in risk.factors if f.name == "confidence")
    assert confidence_factor.points == round(20 * 0.70)


def test_score_never_exceeds_one_hundred():
    finding = {"severity": "Critical", "confidence": 100, "category": "AuthSession"}
    risk = _scorer().score(finding, exposure="INTERNET", correlation_points=999, correlation_reasons=["x"])
    assert risk.score <= 100
