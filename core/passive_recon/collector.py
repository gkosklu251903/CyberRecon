from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class RawAsset:
    """One unvalidated sighting of an asset, before normalization/dedup (Ders 28 item 1's
    Collectors -> Normalize stage)."""

    type: str
    value: str
    source: str
    attributes: Dict[str, Any] = field(default_factory=dict)


class PassiveReconCollector:
    """Reads data the scan already collected passively - Ders 22's NetworkDiscovery
    (DNS/reverse DNS) and Ders 27's ThreatIntelEngine (ASN/organization/certificate/
    passive subdomains) - and turns it into raw asset sightings. Makes zero network
    requests of its own: no brute-force, no probing, purely a synthesis layer."""

    def collect(
        self,
        target_domain: str,
        network_report: Dict[str, Any],
        threat_intel_report: Dict[str, Any],
    ) -> List[RawAsset]:
        raw: List[RawAsset] = []

        raw.append(RawAsset(type="domain", value=target_domain, source="dns"))

        for address in network_report.get("ip_addresses", []) or []:
            raw.append(RawAsset(type="ip", value=address, source="dns"))

        for address, hostname in (network_report.get("reverse_dns") or {}).items():
            if hostname:
                raw.append(
                    RawAsset(
                        type="subdomain",
                        value=hostname,
                        source="reverse_dns",
                        attributes={"resolved_ip": address},
                    )
                )

        for ip_entry in threat_intel_report.get("ip", []) or []:
            address = ip_entry.get("address")
            if address:
                raw.append(
                    RawAsset(
                        type="ip",
                        value=address,
                        source="threat_intel",
                        attributes={
                            "hosting_type": ip_entry.get("hosting_type"),
                            "reverse_dns": ip_entry.get("reverse_dns"),
                        },
                    )
                )

            asn = ip_entry.get("asn")
            if asn:
                raw.append(
                    RawAsset(
                        type="asn",
                        value=asn,
                        source="threat_intel",
                        attributes={"country": ip_entry.get("country"), "network": ip_entry.get("network")},
                    )
                )

            organization = ip_entry.get("organization")
            if organization:
                raw.append(RawAsset(type="organization", value=organization, source="threat_intel"))

        certificate = threat_intel_report.get("certificate") or {}
        fingerprint = certificate.get("fingerprint_sha256")
        if fingerprint:
            raw.append(
                RawAsset(
                    type="certificate",
                    value=fingerprint,
                    source="certificate_transparency",
                    attributes={
                        "common_name": certificate.get("common_name"),
                        "issuer": certificate.get("issuer"),
                        "san": certificate.get("san", []),
                        "valid_from": certificate.get("valid_from"),
                        "valid_until": certificate.get("valid_until"),
                    },
                )
            )
        for hostname in certificate.get("san", []) or []:
            raw.append(RawAsset(type="subdomain", value=hostname, source="certificate_transparency"))

        domain_intel = threat_intel_report.get("domain") or {}
        for subdomain in domain_intel.get("passive_subdomains", []) or []:
            hostname = subdomain.get("hostname")
            if not hostname:
                continue
            for source in (subdomain.get("source") or "dns").split("+"):
                raw.append(RawAsset(type="subdomain", value=hostname, source=source))

        return raw
