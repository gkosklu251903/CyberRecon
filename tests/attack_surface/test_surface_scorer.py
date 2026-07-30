import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.surface_scorer import SurfaceScorer
from models.attack_surface import API, DOMAIN, SurfaceAsset

CONFIG = {
    "risk_weights": {"exposure": 35, "criticality": 35, "finding_impact": 30},
    "finding_severity_weight": {"Critical": 100, "High": 60, "Medium": 30, "Low": 10, "Info": 2},
    "finding_impact_bonus_per_extra": 5,
    "finding_impact_bonus_cap": 30,
    "risk_bands": [{"min": 75, "level": "HIGH"}, {"min": 45, "level": "MEDIUM"}, {"min": 0, "level": "LOW"}],
}


def _asset(**overrides):
    base = dict(id="a", type=DOMAIN, value="example.com", exposure=0, criticality=0)
    base.update(overrides)
    return SurfaceAsset(**base)


def test_no_findings_means_zero_finding_impact():
    scorer = SurfaceScorer(CONFIG)
    asset = _asset()

    assert scorer.finding_impact(asset) == 0


def test_finding_impact_uses_worst_severity_plus_bonus():
    scorer = SurfaceScorer(CONFIG)
    asset = _asset()
    asset.findings = ["F-1", "F-2", "F-3"]
    asset.finding_severity_counts = {"High": 2, "Low": 1}

    # worst severity (High=60) + bonus for 2 extra findings (2*5=10) = 70
    assert scorer.finding_impact(asset) == 70


def test_finding_impact_bonus_is_capped():
    scorer = SurfaceScorer(CONFIG)
    asset = _asset()
    asset.findings = [f"F-{i}" for i in range(20)]
    asset.finding_severity_counts = {"Critical": 1}

    assert scorer.finding_impact(asset) == 100


def test_score_combines_exposure_criticality_and_finding_impact():
    """Ders 38 item 7's worked example: high exposure + high criticality + real findings
    combine into a HIGH attack surface risk."""
    scorer = SurfaceScorer(CONFIG)
    asset = _asset(type=API, exposure=90, criticality=85)
    asset.findings = ["F-1"]
    asset.finding_severity_counts = {"High": 1}

    scorer.score(asset)

    assert asset.risk_score == round(90 * 0.35 + 85 * 0.35 + 60 * 0.30)
    assert asset.risk_level == "HIGH"


def test_low_exposure_and_criticality_score_low_risk():
    scorer = SurfaceScorer(CONFIG)
    asset = _asset(exposure=20, criticality=10)

    scorer.score(asset)

    assert asset.risk_level == "LOW"


def test_rank_orders_by_risk_score_and_drops_zero_risk_assets():
    scorer = SurfaceScorer(CONFIG)
    high = _asset(id="high", exposure=100, criticality=100)
    zero = _asset(id="zero", exposure=0, criticality=0)
    scorer.score_all([high, zero])

    ranked = scorer.rank([high, zero], limit=5)

    assert [entry["id"] for entry in ranked] == ["high"]
