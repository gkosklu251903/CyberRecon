from __future__ import annotations

import ipaddress
from typing import Any, Dict, List, Optional, Tuple

from core.threat_intel.asn_provider import ASNProvider
from core.threat_intel.base_provider import ThreatIntelProvider

# Substring -> hosting category (Ders 27 item 6). Matched against the ASN organization
# name, so this is a heuristic, not a certainty - hence the reduced confidence below.
HOSTING_KEYWORDS: List[Tuple[str, str]] = [
    ("amazon", "Cloud"),
    ("aws", "Cloud"),
    ("google", "Cloud"),
    ("microsoft", "Cloud"),
    ("azure", "Cloud"),
    ("digitalocean", "Hosting"),
    ("linode", "Hosting"),
    ("ovh", "Hosting"),
    ("hetzner", "Hosting"),
    ("vultr", "Hosting"),
    ("cloudflare", "CDN/Hosting"),
    ("fastly", "CDN/Hosting"),
    ("akamai", "CDN/Hosting"),
    ("hosting", "Hosting"),
    ("data center", "Datacenter"),
    ("datacenter", "Datacenter"),
    ("telecom", "ISP"),
    ("communications", "ISP"),
    ("broadband", "ISP"),
    ("cable", "ISP"),
]
HOSTING_CLASSIFICATION_CONFIDENCE = 0.81


class IPProvider(ThreatIntelProvider):
    """Rolls ASN lookup + a hosting-category heuristic into one IP intelligence result
    (Ders 27 items 1/6). Never labels a residential/ISP address as 'hosting' just because
    an ASN was found - the category comes only from matching the org name, and is
    'Unknown' when nothing matches."""

    name = "ip_intelligence"

    def __init__(self, asn_provider: Optional[ASNProvider] = None) -> None:
        self.asn_provider = asn_provider or ASNProvider()

    def lookup(self, indicator: str, reverse_dns: Optional[str] = None) -> Dict[str, Any]:
        try:
            address = ipaddress.ip_address(indicator)
        except ValueError:
            return {}

        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            return {
                "asn": None,
                "organization": None,
                "country": None,
                "network": None,
                "hosting_type": "Private/Reserved",
                "reverse_dns": reverse_dns,
                "confidence": 0.5,
                "evidence": ["RFC1918/reserved address space"],
            }

        asn_info = self.asn_provider.lookup(str(address))
        organization = asn_info.get("organization")
        hosting_type, evidence = self._classify_hosting(organization)

        return {
            "asn": asn_info.get("asn"),
            "organization": organization,
            "country": asn_info.get("country"),
            "network": asn_info.get("network"),
            "hosting_type": hosting_type,
            "reverse_dns": reverse_dns,
            "confidence": asn_info.get("confidence", 0.0),
            "evidence": evidence,
        }

    def _classify_hosting(self, organization: Optional[str]) -> Tuple[str, List[str]]:
        if not organization:
            return "Unknown", []
        normalized = organization.lower()
        for keyword, category in HOSTING_KEYWORDS:
            if keyword in normalized:
                return category, [f"organization name matched '{keyword}'"]
        return "Unknown", []
