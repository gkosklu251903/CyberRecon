import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.criticality_analyzer import CriticalityAnalyzer
from models.attack_surface import API, SUBDOMAIN, SurfaceAsset

CONFIG = {
    "criticality_type_base": {"SUBDOMAIN": 40, "API": 70},
    "criticality_keywords": {
        "critical": {"score": 100, "values": ["admin"]},
        "high": {"score": 80, "values": ["api"]},
    },
}


def _asset(asset_type, value):
    return SurfaceAsset(id=f"{asset_type}:{value}", type=asset_type, value=value)


def test_plain_subdomain_stays_at_type_baseline():
    analyzer = CriticalityAnalyzer(CONFIG)
    blog = _asset(SUBDOMAIN, "blog.example.com")

    analyzer.analyze([blog])

    assert blog.criticality == 40


def test_admin_keyword_overrides_baseline_with_critical_score():
    """Ders 38 item 6's worked example: a Public Admin API scores much higher than a
    Public Blog even though both could share the same exposure."""
    analyzer = CriticalityAnalyzer(CONFIG)
    admin = _asset(SUBDOMAIN, "admin.example.com")

    analyzer.analyze([admin])

    assert admin.criticality == 100


def test_criticality_never_drops_below_the_type_baseline():
    analyzer = CriticalityAnalyzer(CONFIG)
    api_asset = _asset(API, "Users Service")

    analyzer.analyze([api_asset])

    assert api_asset.criticality == 70


def test_keyword_can_raise_above_the_type_baseline():
    analyzer = CriticalityAnalyzer(CONFIG)
    api_asset = _asset(API, "Admin Panel")

    analyzer.analyze([api_asset])

    assert api_asset.criticality == 100
