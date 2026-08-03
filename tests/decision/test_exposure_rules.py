import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.decision.correlation_engine import AssetGroup
from core.decision.decision_context import DecisionContext
from core.decision.rules.exposure_rules import ExposureRule
from models.attack_surface import DOMAIN, EXPOSURE_INTERNAL, EXPOSURE_PUBLIC, SurfaceAsset
from models.secret import API_KEY, Secret


def _asset(exposure_class, exposure=80):
    return SurfaceAsset(
        id="A-1", type=DOMAIN, value="app.internal", exposure=exposure, exposure_class=exposure_class
    )


def _secret(risk_level="HIGH"):
    return Secret(
        id="S-001",
        type=API_KEY,
        source="html",
        location="app.internal/x.js",
        fingerprint="f",
        confidence=0.8,
        confidence_label="HIGH",
        severity="HIGH",
        masked_value="***",
        risk_score=70,
        risk_level=risk_level,
    )


def test_public_asset_with_findings_raises_priority():
    """Ders 43 item 15: Internet-facing + Sensitive Service -> priority artir."""
    group = AssetGroup(asset_key="app.internal", asset=_asset(EXPOSURE_PUBLIC), secrets=[_secret()])
    context = DecisionContext(target="app.internal", config={"scoring": {"weights": {"exposure": 0.20}}})

    matches = ExposureRule().evaluate(group, context)
    assert len(matches) == 1
    assert matches[0].contribution > 0


def test_internal_asset_with_only_low_risk_findings_lowers_priority():
    """Ders 43 item 15: Internal-only + Low Risk -> priority azalt."""
    group = AssetGroup(
        asset_key="app.internal", asset=_asset(EXPOSURE_INTERNAL), secrets=[_secret(risk_level="LOW")]
    )
    context = DecisionContext(target="app.internal", config={})

    matches = ExposureRule().evaluate(group, context)
    assert len(matches) == 1
    assert matches[0].contribution < 0


def test_no_findings_means_no_match():
    group = AssetGroup(asset_key="app.internal", asset=_asset(EXPOSURE_PUBLIC))
    context = DecisionContext(target="app.internal", config={})
    assert ExposureRule().evaluate(group, context) == []
