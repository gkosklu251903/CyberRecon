from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Optional


class AssetNormalizer:
    """Collapses the different spellings the same real-world asset can arrive in
    (Ders 28 item 3) - `EXAMPLE.COM`, `example.com.`, `https://example.com` are all the
    same domain - so the deduplicator can key on a single canonical value."""

    def normalize(self, asset_type: str, raw_value: str) -> Optional[str]:
        if raw_value is None:
            return None
        value = raw_value.strip()
        if not value:
            return None

        if asset_type in ("domain", "subdomain"):
            return self._normalize_hostname(value)
        if asset_type == "ip":
            return self._normalize_ip(value)
        if asset_type == "asn":
            return self._normalize_asn(value)
        return value

    def _normalize_hostname(self, value: str) -> Optional[str]:
        if "://" in value:
            parsed = urllib.parse.urlparse(value)
            value = parsed.hostname or value
        value = value.strip().rstrip(".").lower()
        return value or None

    def _normalize_ip(self, value: str) -> Optional[str]:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None

    def _normalize_asn(self, value: str) -> Optional[str]:
        value = value.strip().upper()
        if not value:
            return None
        digits = value[2:] if value.startswith("AS") else value
        if not digits.isdigit():
            return None
        return f"AS{digits}"
