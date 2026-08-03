import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.exposure_analyzer import ExposureAnalyzer
from models.attack_surface import DOMAIN, EXPOSURE_EXTERNAL, EXPOSURE_PUBLIC, IP, TECHNOLOGY, SurfaceAsset

CONFIG = {
    "exposure_weights": {"PUBLIC": 100, "EXTERNAL": 80, "INTERNAL": 40, "UNKNOWN": 20},
    "exposure_class_by_type": {"DOMAIN": "PUBLIC", "IP": "EXTERNAL", "TECHNOLOGY": "UNKNOWN"},
    "exposure_bands": [
        {"min": 80, "label": "high"},
        {"min": 40, "label": "medium"},
        {"min": 0, "label": "low"},
    ],
}


def _asset(asset_type, value):
    return SurfaceAsset(id=f"{asset_type}:{value}", type=asset_type, value=value)


def test_analyze_assigns_class_and_score_from_type():
    analyzer = ExposureAnalyzer(CONFIG)
    domain = _asset(DOMAIN, "example.com")
    ip = _asset(IP, "1.2.3.4")

    analyzer.analyze([domain, ip])

    assert domain.exposure_class == EXPOSURE_PUBLIC
    assert domain.exposure == 100
    assert ip.exposure_class == EXPOSURE_EXTERNAL
    assert ip.exposure == 80


def test_unmapped_type_falls_back_to_unknown():
    analyzer = ExposureAnalyzer(CONFIG)
    technology = _asset(TECHNOLOGY, "nginx")

    analyzer.analyze([technology])

    assert technology.exposure == 20


def test_summary_buckets_assets_into_bands():
    analyzer = ExposureAnalyzer(CONFIG)
    domain = _asset(DOMAIN, "example.com")
    ip = _asset(IP, "1.2.3.4")
    technology = _asset(TECHNOLOGY, "nginx")
    analyzer.analyze([domain, ip, technology])

    summary = analyzer.summary([domain, ip, technology])

    assert summary == {"high": 2, "medium": 0, "low": 1}


def test_band_for_uses_highest_matching_threshold():
    analyzer = ExposureAnalyzer(CONFIG)

    assert analyzer.band_for(100) == "high"
    assert analyzer.band_for(50) == "medium"
    assert analyzer.band_for(0) == "low"
