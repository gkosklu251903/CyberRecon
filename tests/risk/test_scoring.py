import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from risk.scoring import Scoring


def test_severity_to_score_known_levels():
    assert Scoring.severity_to_score("Critical") == 25
    assert Scoring.severity_to_score("High") == 15
    assert Scoring.severity_to_score("Medium") == 8
    assert Scoring.severity_to_score("Low") == 4
    assert Scoring.severity_to_score("Info") == 1


def test_severity_to_score_unknown_severity_defaults_to_zero():
    assert Scoring.severity_to_score("Unknown") == 0


def test_confidence_to_score_boundaries():
    assert Scoring.confidence_to_score(100) == 0
    assert Scoring.confidence_to_score(90) == 0
    assert Scoring.confidence_to_score(89) == 2
    assert Scoring.confidence_to_score(75) == 2
    assert Scoring.confidence_to_score(74) == 4
    assert Scoring.confidence_to_score(50) == 4
    assert Scoring.confidence_to_score(49) == 6
    assert Scoring.confidence_to_score(0) == 6


def test_map_risk_to_label_boundaries():
    assert Scoring.map_risk_to_label(0) == "Low"
    assert Scoring.map_risk_to_label(20) == "Low"
    assert Scoring.map_risk_to_label(21) == "Medium"
    assert Scoring.map_risk_to_label(50) == "Medium"
    assert Scoring.map_risk_to_label(51) == "High"
    assert Scoring.map_risk_to_label(80) == "High"
    assert Scoring.map_risk_to_label(81) == "Critical"
    assert Scoring.map_risk_to_label(150) == "Critical"
