from __future__ import annotations

from typing import Any, Dict

from plugins.base import DNSPlugin


class DnsInsightPlugin(DNSPlugin):
    """Ders 35 item 7's builtin DNS plugin - summarizes the DNS records
    core/network_discovery already resolved, rather than re-querying DNS itself."""

    name = "dns"
    version = "1.0.0"
    description = "Summarizes DNS records already collected for this scan."
    author = "CyberRecon"

    def run(self, context: Any) -> Dict[str, Any]:
        network_report = (getattr(context, "shared_results", None) or {}).get("network", {}) or {}
        dns_records = network_report.get("dns_records", {}) or {}

        return {
            "data": {
                "domain": network_report.get("domain"),
                "record_counts": {record_type: len(values) for record_type, values in dns_records.items()},
                "ip_addresses": network_report.get("ip_addresses", []),
            },
            "findings": [],
        }
