import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.passive_recon.deduplicator import AssetDeduplicator


def test_merges_repeated_sightings_into_one_asset():
    entries = [
        ("subdomain", "api.example.com", "dns", {}),
        ("subdomain", "api.example.com", "certificate_transparency", {}),
        ("subdomain", "api.example.com", "threat_intel", {}),
    ]

    assets = AssetDeduplicator().deduplicate(entries)

    assert len(assets) == 1
    asset = assets[0]
    assert asset.value == "api.example.com"
    assert {source.name for source in asset.sources} == {"dns", "certificate_transparency", "threat_intel"}


def test_different_types_are_not_merged_even_with_same_value():
    entries = [
        ("domain", "example.com", "dns", {}),
        ("subdomain", "example.com", "certificate_transparency", {}),
    ]

    assets = AssetDeduplicator().deduplicate(entries)

    assert len(assets) == 2
    assert {asset.type for asset in assets} == {"domain", "subdomain"}


def test_different_values_stay_separate():
    entries = [
        ("subdomain", "api.example.com", "dns", {}),
        ("subdomain", "www.example.com", "dns", {}),
    ]

    assets = AssetDeduplicator().deduplicate(entries)

    assert {asset.value for asset in assets} == {"api.example.com", "www.example.com"}


def test_first_non_empty_attribute_wins_later_blanks_dont_overwrite():
    entries = [
        ("ip", "93.184.216.34", "threat_intel", {"hosting_type": "Cloud"}),
        ("ip", "93.184.216.34", "dns", {"hosting_type": None}),
    ]

    assets = AssetDeduplicator().deduplicate(entries)

    assert assets[0].attributes["hosting_type"] == "Cloud"


def test_later_source_fills_a_gap_the_first_source_left_empty():
    entries = [
        ("ip", "93.184.216.34", "dns", {}),
        ("ip", "93.184.216.34", "threat_intel", {"hosting_type": "Cloud"}),
    ]

    assets = AssetDeduplicator().deduplicate(entries)

    assert assets[0].attributes["hosting_type"] == "Cloud"


def test_empty_input_returns_empty_list():
    assert AssetDeduplicator().deduplicate([]) == []
