from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

from core.threat_intel.base_provider import ThreatIntelProvider

NAMESERVER_CONFIDENCE = 0.9
CERTIFICATE_SUBDOMAIN_CONFIDENCE = 0.9
DNS_SUBDOMAIN_CONFIDENCE = 0.7

WhoisClient = Callable[[str], Optional[str]]


class DomainProvider(ThreatIntelProvider):
    """Rolls up domain-level intelligence (Ders 27 items 7/8) from data the scan already
    collected passively - DNS records and certificate SAN entries - plus an optional
    registrar lookup. `whois_client` defaults to None (no registrar lookup performed)
    rather than inventing a value, since this codebase makes no outbound WHOIS calls by
    default; callers that want registrar data inject a client explicitly."""

    name = "domain_intelligence"

    def __init__(self, whois_client: Optional[WhoisClient] = None) -> None:
        self.whois_client = whois_client

    def lookup(self, indicator: str, dns_records: Optional[Dict[str, List[str]]] = None) -> Dict[str, Any]:
        if not indicator:
            return {}

        dns_records = dns_records or {}
        nameservers = list(dns_records.get("NS", []))

        registrar = None
        if self.whois_client is not None:
            try:
                registrar = self.whois_client(indicator)
            except Exception:  # noqa: BLE001 - an unreachable WHOIS server must not break the scan
                registrar = None

        confidence = 0.0
        if registrar:
            confidence = max(confidence, 0.7)
        if nameservers:
            confidence = max(confidence, NAMESERVER_CONFIDENCE)

        return {"registrar": registrar, "nameservers": nameservers, "confidence": confidence}

    def passive_subdomains(
        self,
        domain: str,
        dns_records: Dict[str, List[str]],
        san_hostnames: List[str],
        collected_at: str,
    ) -> List[Dict[str, Any]]:
        """Passive subdomain intelligence (Ders 27 item 8) - hostnames observed via DNS
        CNAME/A records or certificate SAN entries. No brute-force, no active probing."""
        normalized_domain = domain.lower().rstrip(".")
        sources_by_host: Dict[str, set] = {}

        for value in dns_records.get("CNAME", []) + dns_records.get("A", []):
            self._collect(sources_by_host, value, "dns", normalized_domain)
        for value in san_hostnames:
            self._collect(sources_by_host, value, "certificate_transparency", normalized_domain)

        entries = []
        for hostname, sources in sorted(sources_by_host.items()):
            confidence = (
                CERTIFICATE_SUBDOMAIN_CONFIDENCE
                if "certificate_transparency" in sources
                else DNS_SUBDOMAIN_CONFIDENCE
            )
            entries.append(
                {
                    "hostname": hostname,
                    "source": "+".join(sorted(sources)),
                    "confidence": confidence,
                    "first_seen": collected_at,
                    "last_seen": collected_at,
                }
            )
        return entries

    def _collect(self, sources_by_host: Dict[str, set], value: str, source: str, domain: str) -> None:
        hostname = value.lower().rstrip(".")
        if hostname == domain or not hostname.endswith(f".{domain}"):
            return
        sources_by_host.setdefault(hostname, set()).add(source)
