from __future__ import annotations

from typing import Any, Dict, List, Tuple

from models.asset import Asset
from models.asset_source import AssetSource

EMPTY_VALUES = (None, "", [], {})

# Normalized (type, value, source, attributes) tuple - what AssetNormalizer produces
# and AssetDeduplicator consumes.
NormalizedEntry = Tuple[str, str, str, Dict[str, Any]]


class AssetDeduplicator:
    """Merges repeated sightings of the same (type, normalized value) into one Asset
    (Ders 28 item 4), unioning their sources (item 5) instead of picking just one. The
    first non-empty value seen for an attribute wins - later sources only fill gaps,
    they never overwrite established facts with blanks."""

    def deduplicate(self, entries: List[NormalizedEntry]) -> List[Asset]:
        assets: Dict[Tuple[str, str], Asset] = {}

        for asset_type, value, source, attributes in entries:
            key = (asset_type, value)
            asset = assets.get(key)
            if asset is None:
                asset = Asset(type=asset_type, value=value)
                assets[key] = asset

            asset.sources.add(AssetSource(name=source))
            for attr_key, attr_value in (attributes or {}).items():
                if attr_value in EMPTY_VALUES:
                    continue
                asset.attributes.setdefault(attr_key, attr_value)

        return list(assets.values())
