import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.attack_surface.asset_classifier import AssetClassifier
from models.attack_surface import DOMAIN, IP, SUBDOMAIN, SurfaceAsset

CONFIG = {
    "known_prefixes": ["www", "api"],
    "shadow_keywords": ["dev", "staging", "old"],
}


def _asset(asset_type, value):
    return SurfaceAsset(id=f"{asset_type}:{value}", type=asset_type, value=value)


def test_root_domain_is_always_known():
    classifier = AssetClassifier(CONFIG)
    known, unknown, shadow = classifier.classify([_asset(DOMAIN, "example.com")])

    assert known == ["example.com"]
    assert unknown == []
    assert shadow == []


def test_known_prefix_subdomain_is_known():
    classifier = AssetClassifier(CONFIG)
    known, _, _ = classifier.classify([_asset(SUBDOMAIN, "api.example.com")])

    assert known == ["api.example.com"]


def test_shadow_keyword_subdomain_is_flagged_shadow():
    classifier = AssetClassifier(CONFIG)
    _, unknown, shadow = classifier.classify([_asset(SUBDOMAIN, "dev.example.com")])

    assert shadow == ["dev.example.com"]
    assert unknown == []


def test_unrecognized_subdomain_is_unknown():
    classifier = AssetClassifier(CONFIG)
    _, unknown, shadow = classifier.classify([_asset(SUBDOMAIN, "random.example.com")])

    assert unknown == ["random.example.com"]
    assert shadow == []


def test_non_domain_assets_are_not_classified():
    classifier = AssetClassifier(CONFIG)
    known, unknown, shadow = classifier.classify([_asset(IP, "1.2.3.4")])

    assert known == unknown == shadow == []
