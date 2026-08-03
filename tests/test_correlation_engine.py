import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.risk.correlation_engine import FindingCorrelationEngine
from core.risk.risk_factors import load_risk_config

CONFIG = {
    "correlation_rules": [
        {
            "id": "CORR-001",
            "label": "a public API with an authentication weakness",
            "conditions": ["public_swagger_exposed", "missing_authentication"],
            "priority": "critical",
        },
        {
            "id": "CORR-002",
            "label": "an exposed service alongside a leaked secret",
            "conditions": ["exposed_service", "git_exposure"],
            "priority": "high",
        },
    ],
    "exploitability_conditions": ["possible_secret"],
    "exploitability_bonus": 4,
}

PRIORITY_POINTS = {"critical": 20, "high": 20, "medium": 12, "low": 6}


def _findings():
    return [
        {"title": "Public Swagger UI", "category": "API"},
        {"title": "Missing Authentication", "category": "API"},
        {"title": "Content-Security-Policy", "category": "Header"},
    ]


def test_no_match_when_conditions_insufficient():
    engine = FindingCorrelationEngine(config=CONFIG)
    matches = engine.correlate({"public_swagger_exposed"}, _findings())
    assert matches == []


def test_matches_when_all_conditions_present():
    engine = FindingCorrelationEngine(config=CONFIG)
    matches = engine.correlate({"public_swagger_exposed", "missing_authentication"}, _findings())

    assert len(matches) == 1
    assert matches[0].id == "CORR-001"
    assert matches[0].priority == "critical"


def test_correlation_links_findings_by_category():
    engine = FindingCorrelationEngine(config=CONFIG)
    matches = engine.correlate({"public_swagger_exposed", "missing_authentication"}, _findings())

    assert set(matches[0].finding_titles) == {"Public Swagger UI", "Missing Authentication"}
    assert "Content-Security-Policy" not in matches[0].finding_titles


def test_correlation_points_for_finding_uses_matched_priority():
    engine = FindingCorrelationEngine(config=CONFIG)
    conditions = {"public_swagger_exposed", "missing_authentication"}
    correlations = engine.correlate(conditions, _findings())

    points, reasons = engine.correlation_points_for_finding(
        {"title": "Public Swagger UI", "category": "API"},
        correlations,
        conditions,
        PRIORITY_POINTS,
        max_points=20,
    )

    assert points == 20
    assert "a public API with an authentication weakness" in reasons


def test_finding_not_in_any_chain_gets_zero_points():
    engine = FindingCorrelationEngine(config=CONFIG)
    conditions = {"public_swagger_exposed", "missing_authentication"}
    correlations = engine.correlate(conditions, _findings())

    points, reasons = engine.correlation_points_for_finding(
        {"title": "Content-Security-Policy", "category": "Header"},
        correlations,
        conditions,
        PRIORITY_POINTS,
        max_points=20,
    )

    assert points == 0
    assert reasons == []


def test_exploitability_bonus_applied_when_condition_and_category_match():
    engine = FindingCorrelationEngine(config=CONFIG)
    conditions = {"possible_secret"}
    points, reasons = engine.correlation_points_for_finding(
        {"title": "Possible API Key", "category": "SecretDiscovery"},
        [],
        conditions,
        PRIORITY_POINTS,
        max_points=20,
    )

    assert points == 4
    assert "a known exploitability indicator" in reasons


def test_exploitability_bonus_not_applied_when_category_mismatch():
    engine = FindingCorrelationEngine(config=CONFIG)
    conditions = {"possible_secret"}
    points, reasons = engine.correlation_points_for_finding(
        {"title": "Unrelated header finding", "category": "Header"},
        [],
        conditions,
        PRIORITY_POINTS,
        max_points=20,
    )

    assert points == 0
    assert reasons == []


def test_malformed_rule_without_conditions_is_skipped():
    engine = FindingCorrelationEngine(config={"correlation_rules": [{"id": "BAD-001"}]})
    assert engine.rules == []


def test_real_risk_yaml_loads_and_produces_at_least_one_rule():
    config = load_risk_config()
    engine = FindingCorrelationEngine(config=config)
    assert len(engine.rules) > 0

    first_rule = engine.rules[0]
    matches = engine.correlate(set(first_rule.conditions), [])
    assert matches[0].id == first_rule.id
