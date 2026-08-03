import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.risk.risk_engine import AdvancedRiskEngine

CONFIG = {
    "weights": {"severity": 30, "confidence": 20, "exposure": 15, "asset_criticality": 15, "correlation": 20},
    "severity_points": {"Critical": 30, "High": 24, "Medium": 16, "Low": 8, "Info": 2},
    "exposure_points": {"INTERNET": 15, "INTERNAL": 5, "UNKNOWN": 10},
    "asset_criticality": {"AuthSession": "CRITICAL", "API": "HIGH", "Header": "LOW"},
    "asset_criticality_points": {"CRITICAL": 15, "HIGH": 11, "MEDIUM": 7, "LOW": 3},
    "score_bands": [
        {"max": 19, "priority": "INFO"},
        {"max": 39, "priority": "LOW"},
        {"max": 59, "priority": "MEDIUM"},
        {"max": 79, "priority": "HIGH"},
        {"max": 100, "priority": "CRITICAL"},
    ],
    "correlation_priority_points": {"critical": 20, "high": 20, "medium": 12, "low": 6},
    "exploitability_conditions": [],
    "exploitability_bonus": 0,
    "correlation_rules": [
        {
            "id": "CORR-001",
            "label": "a public API with an authentication weakness",
            "conditions": ["public_swagger_exposed", "missing_authentication"],
            "priority": "critical",
        }
    ],
}


def _engine() -> AdvancedRiskEngine:
    return AdvancedRiskEngine(config=CONFIG)


def _findings():
    return [
        {"title": "Public Swagger UI", "severity": "Medium", "confidence": 80, "category": "API"},
        {"title": "Missing Authentication", "severity": "High", "confidence": 90, "category": "API"},
        {"title": "Content-Security-Policy", "severity": "Low", "confidence": 90, "category": "Header"},
    ]


def test_evaluate_scores_every_finding():
    result = _engine().evaluate(_findings(), set(), network_report={}, threat_intel_report={})
    assert len(result["findings"]) == 3
    assert all("risk" in finding for finding in result["findings"])


def test_priority_queue_sorted_descending_by_score():
    conditions = {"public_swagger_exposed", "missing_authentication"}
    result = _engine().evaluate(_findings(), conditions, network_report={}, threat_intel_report={})

    scores = [entry["score"] for entry in result["priority_queue"]]
    assert scores == sorted(scores, reverse=True)
    assert result["priority_queue"][0]["title"] in {"Public Swagger UI", "Missing Authentication"}


def test_correlated_findings_outrank_uncorrelated_ones():
    conditions = {"public_swagger_exposed", "missing_authentication"}
    result = _engine().evaluate(_findings(), conditions, network_report={}, threat_intel_report={})

    by_title = {entry["title"]: entry["score"] for entry in result["priority_queue"]}
    assert by_title["Public Swagger UI"] > by_title["Content-Security-Policy"]


def test_correlations_are_included_in_output():
    conditions = {"public_swagger_exposed", "missing_authentication"}
    result = _engine().evaluate(_findings(), conditions, network_report={}, threat_intel_report={})

    assert len(result["correlations"]) == 1
    assert result["correlations"][0]["id"] == "CORR-001"


def test_no_conditions_means_no_correlations():
    result = _engine().evaluate(_findings(), set(), network_report={}, threat_intel_report={})
    assert result["correlations"] == []


def test_exposure_unknown_with_no_ip_addresses():
    result = _engine().evaluate([], set(), network_report={}, threat_intel_report={})
    assert result["exposure"] == "UNKNOWN"


def test_exposure_internet_when_public_ip_resolves():
    network_report = {"ip_addresses": ["93.184.216.34"]}
    result = _engine().evaluate([], set(), network_report=network_report, threat_intel_report={})
    assert result["exposure"] == "INTERNET"


def test_exposure_internal_when_all_resolved_ips_are_private():
    network_report = {"ip_addresses": ["192.168.1.10"]}
    threat_intel_report = {"ip": [{"address": "192.168.1.10", "hosting_type": "Private/Reserved"}]}
    result = _engine().evaluate(
        [], set(), network_report=network_report, threat_intel_report=threat_intel_report
    )
    assert result["exposure"] == "INTERNAL"


def test_scored_findings_preserve_original_fields():
    result = _engine().evaluate(_findings(), set(), network_report={}, threat_intel_report={})
    first = result["findings"][0]
    assert first["title"] == "Public Swagger UI"
    assert first["category"] == "API"
    assert "score" in first["risk"] and "priority" in first["risk"]
