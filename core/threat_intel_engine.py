from __future__ import annotations

from typing import Any, Dict, List, Optional

from cache.threat_intel_cache import ThreatIntelCache
from core.threat_intel.cdn_provider import CDNProvider
from core.threat_intel.certificate_provider import CertificateProvider
from core.threat_intel.domain_provider import DomainProvider
from core.threat_intel.ip_provider import IPProvider
from models.domain_intelligence import DomainIntelligence, PassiveSubdomain
from models.ip_intelligence import IPIntelligence
from models.threat_intel import utc_now


class ThreatIntelEngine:
    """Coordinates every passive intelligence provider into one report per scan (Ders 27
    items 15/17), cached per indicator. Pure orchestration - each provider owns its own
    lookup logic; this only combines their outputs and feeds
    core/relationship_engine.py's Knowledge Graph."""

    def __init__(
        self,
        ip_provider: Optional[IPProvider] = None,
        domain_provider: Optional[DomainProvider] = None,
        certificate_provider: Optional[CertificateProvider] = None,
        cdn_provider: Optional[CDNProvider] = None,
        cache: Optional[ThreatIntelCache] = None,
    ) -> None:
        self.ip_provider = ip_provider or IPProvider()
        self.domain_provider = domain_provider or DomainProvider()
        self.certificate_provider = certificate_provider or CertificateProvider()
        self.cdn_provider = cdn_provider or CDNProvider()
        self.cache = cache or ThreatIntelCache()

    def analyze(
        self,
        domain: str,
        ip_addresses: List[str],
        dns_records: Dict[str, List[str]],
        headers: Dict[str, str],
        reverse_dns: Optional[Dict[str, Optional[str]]] = None,
    ) -> Dict[str, Any]:
        if not domain:
            return {"ip": [], "domain": {}, "certificate": {}, "cdn": {}}

        reverse_dns = reverse_dns or {}

        ip_intelligence = [self._lookup_ip(address, reverse_dns.get(address)) for address in ip_addresses]
        certificate = self._lookup_certificate(domain)
        cdn = self.cdn_provider.detect(dns_records, headers)

        collected_at = utc_now().isoformat()
        passive_subdomains_raw = self.domain_provider.passive_subdomains(
            domain, dns_records, certificate.get("san", []), collected_at
        )
        domain_intelligence = self._lookup_domain(domain, dns_records, passive_subdomains_raw)

        return {
            "ip": [entry.to_dict() for entry in ip_intelligence],
            "domain": domain_intelligence.to_dict(),
            "certificate": certificate,
            "cdn": cdn,
        }

    def _lookup_ip(self, address: str, reverse: Optional[str]) -> IPIntelligence:
        cache_key = f"ip:{address}"
        cached = self.cache.get(cache_key)
        if cached is not None:
            data = cached.value
        else:
            data = self.ip_provider.lookup(address, reverse_dns=reverse)
            self.cache.set(cache_key, data, data.get("confidence", 0.0), self.ip_provider.name)

        return IPIntelligence(
            address=address,
            asn=data.get("asn"),
            organization=data.get("organization"),
            country=data.get("country"),
            network=data.get("network"),
            hosting_type=data.get("hosting_type", "Unknown"),
            reverse_dns=data.get("reverse_dns", reverse),
            confidence=data.get("confidence", 0.0),
            source=self.ip_provider.name,
            evidence=data.get("evidence", []),
        )

    def _lookup_certificate(self, domain: str) -> Dict[str, Any]:
        cache_key = f"certificate:{domain}"
        cached = self.cache.get(cache_key)
        if cached is not None:
            return cached.value
        data = self.certificate_provider.lookup(domain)
        self.cache.set(cache_key, data, data.get("confidence", 0.0), self.certificate_provider.name)
        return data

    def _lookup_domain(
        self,
        domain: str,
        dns_records: Dict[str, List[str]],
        passive_subdomains_raw: List[Dict[str, Any]],
    ) -> DomainIntelligence:
        data = self.domain_provider.lookup(domain, dns_records=dns_records)
        subdomains = [PassiveSubdomain(**entry) for entry in passive_subdomains_raw]
        return DomainIntelligence(
            domain=domain,
            registrar=data.get("registrar"),
            nameservers=data.get("nameservers", []),
            passive_subdomains=subdomains,
            confidence=data.get("confidence", 0.0),
            source=self.domain_provider.name,
        )
