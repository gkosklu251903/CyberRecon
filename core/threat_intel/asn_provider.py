from __future__ import annotations

import ipaddress
from typing import Any, Dict, Optional

import dns.resolver

from core.threat_intel.base_provider import ThreatIntelProvider

ASN_CONFIDENCE = 0.99


class ASNProvider(ThreatIntelProvider):
    """Resolves an IP to its announcing ASN/organization via Team Cymru's public DNS
    lookup service (Ders 27 item 2) - a passive, read-only DNS query, not a scan of the
    target itself. `resolver` is injectable so tests never hit the network."""

    name = "asn_cymru_dns"

    def __init__(self, resolver: Optional[Any] = None, timeout: float = 5.0) -> None:
        self.resolver = resolver or self._default_resolver(timeout)

    def _default_resolver(self, timeout: float) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver()
        resolver.timeout = timeout
        resolver.lifetime = timeout * 2
        return resolver

    def lookup(self, indicator: str) -> Dict[str, Any]:
        try:
            address = ipaddress.ip_address(indicator)
        except ValueError:
            return {}
        if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
            return {"asn": None, "organization": None, "country": None, "network": None, "confidence": 0.0}
        if address.version != 4:
            # Team Cymru's origin lookup zone used here only covers IPv4.
            return {}

        origin = self._query_origin(str(address))
        if origin is None:
            return {}

        asn = origin["asn"]
        org_name = self._query_org_name(asn)

        return {
            "asn": f"AS{asn}",
            "organization": org_name,
            "country": origin["country"],
            "network": origin["network"],
            "confidence": ASN_CONFIDENCE,
        }

    def _query_origin(self, ip: str) -> Optional[Dict[str, str]]:
        reversed_octets = ".".join(reversed(ip.split(".")))
        name = f"{reversed_octets}.origin.asn.cymru.com"
        answer = self._query_txt(name)
        if not answer:
            return None
        # "ASN | BGP Prefix | CC | Registry | Allocated"
        parts = [part.strip() for part in answer.split("|")]
        if len(parts) < 3:
            return None
        return {"asn": parts[0], "network": parts[1], "country": parts[2]}

    def _query_org_name(self, asn: str) -> Optional[str]:
        answer = self._query_txt(f"AS{asn}.asn.cymru.com")
        if not answer:
            return None
        # "ASN | CC | Registry | Allocated | AS Name"
        parts = [part.strip() for part in answer.split("|")]
        return parts[-1] if parts else None

    def _query_txt(self, name: str) -> Optional[str]:
        try:
            answers = self.resolver.resolve(name, "TXT")
        except Exception:  # noqa: BLE001 - one unreachable passive source must not break the scan
            return None

        for record in answers:
            if hasattr(record, "strings"):
                decoded = " ".join(part.decode("utf-8", errors="ignore") for part in record.strings)
            else:
                decoded = str(record)
            return decoded.strip('"')
        return None
