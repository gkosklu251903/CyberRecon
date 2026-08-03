import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.correlation.correlation_engine import AssetFindingCorrelationEngine
from core.correlation.correlation_rules import load_correlation_config
from models.asset_relationship import DEPENDENCY, HISTORICAL, RELATED_FINDING, SAME_ASSET, SAME_TECHNOLOGY
from models.finding_lifecycle import STATUS_NEW, STATUS_PERSISTENT, FindingLifecycle

CONFIG = {
    "correlation_rules": [
        {"id": "CORR2-001", "type": "SAME_ASSET", "label": "same asset", "weight": 1.0, "confidence": 1.0},
        {
            "id": "CORR2-002",
            "type": "SAME_TECHNOLOGY",
            "label": "same technology",
            "weight": 0.7,
            "confidence": 0.85,
        },
        {
            "id": "CORR2-003",
            "type": "SAME_ENDPOINT",
            "label": "same endpoint",
            "weight": 0.8,
            "confidence": 0.9,
        },
        {
            "id": "CORR2-004",
            "type": "SAME_SERVICE",
            "label": "same service",
            "weight": 0.75,
            "confidence": 0.9,
        },
        {
            "id": "CORR2-005",
            "type": "SAME_CATEGORY",
            "label": "same category",
            "weight": 0.6,
            "confidence": 0.8,
        },
        {
            "id": "CORR2-006",
            "type": "RELATED_FINDING",
            "label": "related finding",
            "weight": 0.65,
            "confidence": 0.72,
        },
        {"id": "CORR2-007", "type": "HISTORICAL", "label": "historical", "weight": 0.8, "confidence": 0.95},
        {"id": "CORR2-008", "type": "DEPENDENCY", "label": "dependency", "weight": 0.5, "confidence": 0.6},
    ],
    "score_points": {
        "SAME_ASSET": 30,
        "SAME_TECHNOLOGY": 15,
        "SAME_ENDPOINT": 20,
        "SAME_SERVICE": 15,
        "SAME_CATEGORY": 10,
        "RELATED_FINDING": 15,
        "HISTORICAL": 10,
        "DEPENDENCY": 10,
    },
    "dependency_pairs": [{"depends_on": "Service", "requires": "Network"}],
    "combine_weights": {"finding_risk": 40, "correlation": 25, "historical": 15, "asset_criticality": 20},
    "historical_status_percent": {"NEW": 0, "ACTIVE": 50, "PERSISTENT": 100, "RESOLVED": 0},
    "priority_bands": [
        {"max": 19, "priority": "INFO"},
        {"max": 39, "priority": "LOW"},
        {"max": 59, "priority": "MEDIUM"},
        {"max": 79, "priority": "HIGH"},
        {"max": 100, "priority": "CRITICAL"},
    ],
}


def _finding(title, category, severity="Medium", score=50):
    return {"title": title, "category": category, "severity": severity, "risk": {"score": score}}


def test_same_asset_detected_for_two_findings_in_one_category_bucket():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header"), _finding("Missing HSTS", "Header")]

    results = engine.correlate(findings, target="example.com")

    assert len(results) == 1
    types = {c.type for c in results[0].correlations}
    assert SAME_ASSET in types


def test_no_same_asset_when_only_one_finding_in_bucket():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header")]

    results = engine.correlate(findings, target="example.com")

    assert len(results) == 1
    assert results[0].correlations == []


def test_same_technology_spans_cms_and_tech_fingerprint_categories():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [
        _finding("Outdated WordPress", "CMS"),
        _finding("Old jQuery version", "TechFingerprint"),
    ]

    results = engine.correlate(findings, target="example.com")

    all_types = {c.type for result in results for c in result.correlations}
    assert SAME_TECHNOLOGY in all_types


def test_dependency_detected_when_both_categories_present():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [
        _finding("Exposed Redis", "Service"),
        _finding("Origin IP exposed without CDN", "Network"),
    ]

    results = engine.correlate(findings, target="example.com")

    all_types = {c.type for result in results for c in result.correlations}
    assert DEPENDENCY in all_types


def test_related_finding_from_condition_correlations():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [
        _finding("Public Swagger UI", "API"),
        _finding("Missing Authentication", "API"),
    ]
    condition_correlations = [
        {
            "id": "CORR-001",
            "label": "a public API with an authentication weakness",
            "priority": "critical",
            "finding_titles": ["Public Swagger UI", "Missing Authentication"],
        }
    ]

    results = engine.correlate(findings, target="example.com", condition_correlations=condition_correlations)

    all_types = {c.type for result in results for c in result.correlations}
    assert RELATED_FINDING in all_types


def test_historical_correlation_uses_lifecycle_status():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header"), _finding("Missing HSTS", "Header")]
    lifecycles = [
        FindingLifecycle(
            fingerprint="Header::Missing CSP",
            target="example.com",
            title="Missing CSP",
            category="Header",
            severity="Medium",
            first_seen="t0",
            last_seen="t2",
            status=STATUS_PERSISTENT,
            occurrences=3,
            scan_ids=["s0", "s1", "s2"],
        ),
        FindingLifecycle(
            fingerprint="Header::Missing HSTS",
            target="example.com",
            title="Missing HSTS",
            category="Header",
            severity="Medium",
            first_seen="t2",
            last_seen="t2",
            status=STATUS_NEW,
            occurrences=1,
            scan_ids=["s2"],
        ),
    ]

    results = engine.correlate(findings, target="example.com", lifecycles=lifecycles)

    assert len(results) == 1
    historical_matches = [c for c in results[0].correlations if c.type == HISTORICAL]
    assert len(historical_matches) == 1
    assert historical_matches[0].finding_titles == ["Missing CSP"]
    assert results[0].historical_summary == {"new": 1, "active": 0, "persistent": 1}


def test_asset_label_uses_target_directly_for_domain_bucket():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header")]

    results = engine.correlate(findings, target="example.com")

    assert results[0].asset == "example.com"


def test_asset_label_annotates_non_domain_bucket():
    engine = AssetFindingCorrelationEngine(config=CONFIG)
    findings = [_finding("Public Swagger UI", "API")]

    results = engine.correlate(findings, target="example.com")

    assert results[0].asset == "example.com [api]"


def test_real_correlation_yaml_loads_and_engine_constructs():
    config = load_correlation_config()
    engine = AssetFindingCorrelationEngine(config=config)
    assert len(engine.rules) > 0

    results = engine.correlate(
        [_finding("Missing CSP", "Header"), _finding("Missing HSTS", "Header")], target="x"
    )
    assert results[0].correlation_score >= 0
