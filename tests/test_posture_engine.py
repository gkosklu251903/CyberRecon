import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.posture.posture_engine import SecurityPostureEngine
from models.finding_lifecycle import STATUS_NEW, STATUS_PERSISTENT, FindingLifecycle

CONFIG = {
    "grading": [
        {"min": 90, "grade": "A"},
        {"min": 80, "grade": "B"},
        {"min": 70, "grade": "C"},
        {"min": 60, "grade": "D"},
        {"min": 0, "grade": "F"},
    ],
    "weights": {
        "risk": 25,
        "critical": 20,
        "persistence": 15,
        "exposure": 15,
        "correlation": 10,
        "trend": 15,
    },
    "severity_weight": {"Critical": 100, "High": 60, "Medium": 30, "Low": 10, "Info": 2},
    "critical_impact": {"critical_weight": 1.0, "high_weight": 0.4, "saturation": 3},
    "exposure_safety_ratio": {"INTERNET": 0.3, "INTERNAL": 0.9, "UNKNOWN": 0.6},
    "attack_surface_scale": 20,
    "trend_percent": {"IMPROVING": 100, "STABLE": 60, "DEGRADING": 20},
    "risk_bands": [
        {"min": 80, "risk": "LOW"},
        {"min": 60, "risk": "MEDIUM"},
        {"min": 40, "risk": "HIGH"},
        {"min": 0, "risk": "CRITICAL"},
    ],
    "decision_priority_bands": [
        {"max": 49, "priority": "HIGH"},
        {"max": 70, "priority": "MEDIUM"},
        {"max": 100, "priority": "LOW"},
    ],
    "categories": {
        "Configuration": ["Header", "Content", "WebAnalysis"],
        "Authentication": ["AuthSession"],
        "Technology": ["CMS", "TechFingerprint"],
        "Exposure": ["Network", "Service", "API"],
    },
    "top_recommendations": 3,
}


def _finding(title, category, severity):
    return {"title": title, "category": category, "severity": severity, "risk": {"score": 50}}


def test_many_low_findings_score_better_than_few_criticals():
    """Ders 34 item 4's worked example: 100 findings, mostly Low, scores meaningfully
    higher than a handful of Critical/High findings - severity concentration matters more
    than raw count."""
    engine = SecurityPostureEngine(config=CONFIG)

    mostly_low = [_finding(f"F-{i}", "Header", "Low") for i in range(84)]
    mostly_low += [_finding("H-1", "Header", "High")]
    posture_mostly_low = engine.evaluate(target="a.com", findings=mostly_low)

    few_critical = [_finding("C-1", "Header", "Critical"), _finding("C-2", "Header", "Critical")]
    few_critical += [_finding("C-3", "Header", "Critical"), _finding("H-1", "Header", "High")]
    posture_few_critical = engine.evaluate(target="b.com", findings=few_critical)

    assert posture_mostly_low.score > posture_few_critical.score


def test_critical_impact_saturates_regardless_of_low_finding_count():
    engine = SecurityPostureEngine(config=CONFIG)
    findings = [_finding(f"C-{i}", "Header", "Critical") for i in range(3)]
    findings += [_finding(f"L-{i}", "Header", "Low") for i in range(50)]

    posture = engine.evaluate(target="a.com", findings=findings)

    critical_factor = next(f for f in posture.breakdown if f.name == "critical")
    assert critical_factor.points == 0


def test_no_findings_still_reflects_unknown_exposure_baseline():
    """No findings scores very well, but not a fabricated 100 - with no network_report at
    all, exposure classification honestly falls back to UNKNOWN rather than assuming
    "safe", so that factor isn't full marks even with zero findings."""
    engine = SecurityPostureEngine(config=CONFIG)

    posture = engine.evaluate(target="a.com", findings=[])

    assert posture.score == 88
    assert posture.grade == "B"
    risk_factor = next(f for f in posture.breakdown if f.name == "risk")
    assert risk_factor.points == risk_factor.max_points
    exposure_factor = next(f for f in posture.breakdown if f.name == "exposure")
    assert exposure_factor.points < exposure_factor.max_points


def test_lifecycle_counts_and_persistence_penalty():
    engine = SecurityPostureEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header", "High"), _finding("Missing HSTS", "Header", "Low")]
    lifecycles = [
        FindingLifecycle(
            fingerprint="Header::Missing CSP",
            target="a.com",
            title="Missing CSP",
            category="Header",
            severity="High",
            first_seen="t0",
            last_seen="t2",
            status=STATUS_PERSISTENT,
            occurrences=3,
            scan_ids=["s0", "s1", "s2"],
        ),
        FindingLifecycle(
            fingerprint="Header::Missing HSTS",
            target="a.com",
            title="Missing HSTS",
            category="Header",
            severity="Low",
            first_seen="t2",
            last_seen="t2",
            status=STATUS_NEW,
            occurrences=1,
            scan_ids=["s2"],
        ),
    ]

    posture = engine.evaluate(target="a.com", findings=findings, lifecycles=lifecycles)

    assert posture.lifecycle_counts == {"new": 1, "persistent": 1, "resolved": 0}
    persistence_factor = next(f for f in posture.breakdown if f.name == "persistence")
    assert persistence_factor.points < persistence_factor.max_points


def test_recommendations_are_capped_and_passed_through():
    engine = SecurityPostureEngine(config=CONFIG)
    recommendations = [{"title": f"Rec {i}"} for i in range(10)]

    posture = engine.evaluate(target="a.com", findings=[], recommendations=recommendations)

    assert posture.priority_recommendations == ["Rec 0", "Rec 1", "Rec 2"]


def test_trend_feeds_into_score_and_output():
    engine = SecurityPostureEngine(config=CONFIG)
    findings = [_finding("Missing CSP", "Header", "Low")]

    improving = engine.evaluate(target="a.com", findings=findings, risk_trend="IMPROVING")
    degrading = engine.evaluate(target="a.com", findings=findings, risk_trend="DEGRADING")

    assert improving.trend == "IMPROVING"
    assert degrading.trend == "DEGRADING"
    assert improving.score > degrading.score


def test_category_health_defaults_to_100_with_no_matching_findings():
    engine = SecurityPostureEngine(config=CONFIG)

    posture = engine.evaluate(target="a.com", findings=[_finding("Missing CSP", "Header", "Low")])

    assert posture.categories["Authentication"] == 100
    assert posture.categories["Configuration"] < 100


def test_json_shape_matches_ders_example():
    engine = SecurityPostureEngine(config=CONFIG)
    posture = engine.evaluate(target="example.com", findings=[])

    payload = posture.to_dict()
    assert payload["target"] == "example.com"
    assert set(payload["security_posture"].keys()) == {"score", "grade", "risk", "trend", "decision_priority"}
    assert "findings" in payload
    assert "lifecycle" in payload
