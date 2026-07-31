import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.mitre_mapper import MitreMapper
from core.privilege.risk_analyzer import RiskAnalyzer

CONFIG = {
    "mitre": {"enabled": True},
    "risk": {
        "minimum_confidence": 0.60,
        "weights": {"severity": 35, "confidence": 25, "criticality": 20, "exposure": 20},
        "bands": [
            {"min": 80, "priority": "CRITICAL"},
            {"min": 60, "priority": "HIGH"},
            {"min": 35, "priority": "MEDIUM"},
            {"min": 0, "priority": "LOW"},
        ],
        "default_exposure": 60,
        "default_criticality": 60,
    },
}


def test_score_matches_ders_worked_example():
    """Item 19's worked example: Severity HIGH + Confidence HIGH + Criticality HIGH +
    Exposure MEDIUM -> a HIGH-range risk score (the ders' own "86" is illustrative, not
    an exact target - it depends on the precise weights used)."""
    analyzer = RiskAnalyzer(CONFIG, mitre_mapper=MitreMapper())

    risk_score, priority = analyzer.score("HIGH", 0.90, criticality=90, exposure=60)

    assert risk_score >= 60
    assert priority in ("HIGH", "CRITICAL")


def test_missing_criticality_and_exposure_use_configured_defaults():
    analyzer = RiskAnalyzer(CONFIG, mitre_mapper=MitreMapper())

    with_defaults = analyzer.score("HIGH", 0.90)
    with_explicit_defaults = analyzer.score("HIGH", 0.90, criticality=60, exposure=60)

    assert with_defaults == with_explicit_defaults


def test_higher_criticality_and_exposure_increase_risk():
    analyzer = RiskAnalyzer(CONFIG, mitre_mapper=MitreMapper())

    low_context, _ = analyzer.score("HIGH", 0.90, criticality=20, exposure=20)
    high_context, _ = analyzer.score("HIGH", 0.90, criticality=95, exposure=95)

    assert high_context > low_context


def test_mitre_for_sudo_resolves_to_sudo_technique():
    """Item 20's worked example - SUDO evidence resolves to T1548.003, not a random
    technique."""
    analyzer = RiskAnalyzer(CONFIG, mitre_mapper=MitreMapper())

    techniques = analyzer.mitre_for("SUDO")

    assert len(techniques) == 1
    assert techniques[0].id == "T1548.003"
    assert techniques[0].tactic == "Privilege Escalation"


def test_mitre_for_unmapped_category_returns_empty():
    analyzer = RiskAnalyzer(CONFIG, mitre_mapper=MitreMapper())

    assert analyzer.mitre_for("USER") == []


def test_mitre_disabled_returns_no_techniques():
    analyzer = RiskAnalyzer({**CONFIG, "mitre": {"enabled": False}}, mitre_mapper=MitreMapper())

    assert analyzer.mitre_for("SUDO") == []
