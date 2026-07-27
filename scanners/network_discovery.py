import datetime
import socket
import ssl
import urllib.parse
from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver
from cryptography import x509
from cryptography.hazmat.backends import default_backend


class NetworkDiscovery:
    """Domain üzerinden DNS, SSL, IP ve CDN bilgisi toplar."""

    CDN_PATTERNS = {
        "Cloudflare": ["cloudflare", "cdn.cloudflare.net"],
        "Akamai": ["akamai", "akadns.net", "akamaiedge.net", "akamai.net"],
        "Fastly": ["fastly", "fastly.net", "akamaized.net"],
        "CloudFront": ["cloudfront", "amazonaws.com"],
    }

    DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    def discover(self, target: str, response: Any) -> Dict[str, Any]:
        domain = self._normalize_target(target)
        ip_addresses = self.resolve_target(domain)
        reverse_dns = self.reverse_dns(ip_addresses)
        dns_records = self.query_dns_records(domain)
        ssl_info = self.analyze_ssl(domain)
        hsts_present = self._check_hsts(response)
        redirect_chain = self.detect_redirects(response)
        cdn_providers = self.detect_cdn(dns_records)
        asset_graph = self.build_asset_graph(domain, ip_addresses, dns_records, ssl_info, cdn_providers)

        network_recommendations = self._build_recommendations(
            ssl_info, dns_records, redirect_chain, hsts_present
        )
        network_risk = self._estimate_risk(ssl_info, dns_records, redirect_chain, hsts_present)

        return {
            "domain": domain,
            "ip_addresses": ip_addresses,
            "reverse_dns": reverse_dns,
            "dns_records": dns_records,
            "ssl_info": ssl_info,
            "hsts_present": hsts_present,
            "redirect_chain": redirect_chain,
            "cdns": cdn_providers,
            "asset_graph": asset_graph,
            "recommendations": network_recommendations,
            "total_risk_score": network_risk,
            "decision_payload": {
                "network_findings": {
                    "ssl": ssl_info,
                    "dns_records": dns_records,
                    "redirect_chain": redirect_chain,
                    "cdns": cdn_providers,
                    "hsts_present": hsts_present,
                },
                "recommendations": network_recommendations,
                "total_risk_score": network_risk,
            },
        }

    def _normalize_target(self, target: str) -> str:
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme and parsed.hostname:
            return parsed.hostname
        return target

    def resolve_target(self, domain: str) -> List[str]:
        addresses = []
        try:
            for family, _, _, _, sockaddr in socket.getaddrinfo(domain, None, proto=socket.IPPROTO_TCP):
                address = sockaddr[0]
                if address not in addresses:
                    addresses.append(address)
        except socket.gaierror:
            pass
        return addresses

    def reverse_dns(self, addresses: List[str]) -> Dict[str, Optional[str]]:
        result: Dict[str, Optional[str]] = {}
        for address in addresses:
            try:
                hostname = socket.gethostbyaddr(address)[0]
                result[address] = hostname
            except (socket.herror, socket.gaierror, OSError):
                result[address] = None
        return result

    def query_dns_records(self, domain: str) -> Dict[str, List[str]]:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 10
        records: Dict[str, List[str]] = {record_type: [] for record_type in self.DNS_RECORD_TYPES}

        for record_type in self.DNS_RECORD_TYPES:
            try:
                answers = resolver.resolve(domain, record_type, raise_on_no_answer=False)
                if not answers.rrset:
                    continue
                for answer in answers:
                    if record_type == "MX":
                        records[record_type].append(str(answer.exchange).rstrip("."))
                    elif record_type == "SOA":
                        records[record_type].append(str(answer))
                    elif record_type == "TXT":
                        decoded = self._decode_text_record(answer)
                        records[record_type].append(decoded)
                    else:
                        records[record_type].append(str(answer).rstrip("."))
            except (
                dns.resolver.NoAnswer,
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
            ):
                continue
        return records

    def _decode_text_record(self, answer: Any) -> str:
        if hasattr(answer, "strings"):
            decoded_strings = []
            for part in answer.strings:
                try:
                    decoded_strings.append(part.decode("utf-8", errors="ignore"))
                except AttributeError:
                    decoded_strings.append(str(part))
            return " ".join(decoded_strings)
        return str(answer)

    def analyze_ssl(self, domain: str) -> Dict[str, Any]:
        ssl_info: Dict[str, Any] = {
            "present": False,
            "subject": None,
            "issuer": None,
            "valid_from": None,
            "valid_until": None,
            "days_left": None,
            "tls_version": None,
            "expired": None,
            "errors": None,
        }

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((domain, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    cert = x509.load_der_x509_certificate(cert_bin, default_backend())
                    ssl_info["present"] = True
                    ssl_info["subject"] = self._format_name(cert.subject)
                    ssl_info["issuer"] = self._format_name(cert.issuer)
                    ssl_info["valid_from"] = cert.not_valid_before.isoformat()
                    ssl_info["valid_until"] = cert.not_valid_after.isoformat()
                    ssl_info["days_left"] = max((cert.not_valid_after - datetime.datetime.utcnow()).days, -1)
                    ssl_info["tls_version"] = ssock.version()
                    ssl_info["expired"] = cert.not_valid_after < datetime.datetime.utcnow()
        except Exception as exc:
            ssl_info["errors"] = str(exc)

        return ssl_info

    def _format_name(self, name: x509.Name) -> str:
        parts = []
        for attribute in name:
            oid_name = getattr(attribute.oid, "_name", None) or attribute.oid.dotted_string
            parts.append(f"{oid_name}={attribute.value}")
        return ", ".join(parts)

    def _check_hsts(self, response: Any) -> bool:
        if not response:
            return False
        return bool(response.headers.get("Strict-Transport-Security"))

    def detect_redirects(self, response: Any) -> List[Dict[str, Any]]:
        chain: List[Dict[str, Any]] = []
        if not response:
            return chain
        for redirect in getattr(response, "history", []):
            chain.append({"status_code": redirect.status_code, "url": redirect.url})
        chain.append({"status_code": response.status_code, "url": response.url})
        return chain

    def detect_cdn(self, dns_records: Dict[str, List[str]]) -> List[str]:
        cdns = set()
        record_candidates = (
            dns_records.get("NS", []) + dns_records.get("CNAME", []) + dns_records.get("A", [])
        )
        for name in record_candidates:
            normalized = name.lower()
            for provider, patterns in self.CDN_PATTERNS.items():
                if any(pattern in normalized for pattern in patterns):
                    cdns.add(provider)
        return sorted(cdns)

    def build_asset_graph(
        self,
        domain: str,
        ip_addresses: List[str],
        dns_records: Dict[str, List[str]],
        ssl_info: Dict[str, Any],
        cdn_providers: List[str],
    ) -> Dict[str, Any]:
        relationships = [
            {"type": "domain", "value": domain},
        ]
        for ip in ip_addresses:
            relationships.append({"type": "ip", "value": ip})
        for record_type, values in dns_records.items():
            for value in values:
                relationships.append({"type": record_type, "value": value})
        for cdn in cdn_providers:
            relationships.append({"type": "cdn", "value": cdn})
        if ssl_info.get("issuer"):
            relationships.append({"type": "ssl_issuer", "value": ssl_info["issuer"]})
        return {
            "domain": domain,
            "relationships": relationships,
        }

    def _estimate_risk(
        self,
        ssl_info: Dict[str, Any],
        dns_records: Dict[str, List[str]],
        redirect_chain: List[Dict[str, Any]],
        hsts_present: bool,
    ) -> int:
        score = 0
        if ssl_info.get("present"):
            if ssl_info.get("expired"):
                score += 15
            elif ssl_info.get("days_left") is not None and ssl_info["days_left"] < 30:
                score += 8
        else:
            score += 10

        if not hsts_present and ssl_info.get("present"):
            score += 4

        if redirect_chain:
            first = redirect_chain[0]
            if (
                first["status_code"] == 301
                and "/https" not in first["url"].lower()
                and ssl_info.get("present")
            ):
                score += 2

        if dns_records.get("TXT"):
            score += 1

        return score

    def _build_recommendations(
        self,
        ssl_info: Dict[str, Any],
        dns_records: Dict[str, List[str]],
        redirect_chain: List[Dict[str, Any]],
        hsts_present: bool,
    ) -> List[str]:
        recommendations = []
        if ssl_info.get("present"):
            if ssl_info.get("expired"):
                recommendations.append("SSL certificate is expired. Renew it immediately.")
            elif ssl_info.get("days_left") is not None and ssl_info["days_left"] < 30:
                recommendations.append("SSL certificate will expire soon. Plan renewal.")
            else:
                recommendations.append("Valid SSL certificate detected.")
        else:
            recommendations.append("No SSL certificate found. Enable HTTPS.")

        if redirect_chain and redirect_chain[0].get("status_code") in {301, 302}:
            recommendations.append("Redirect chain detected. Verify HTTPS enforcement and HSTS.")
        else:
            if ssl_info.get("present") and not redirect_chain:
                recommendations.append("HTTPS is available but redirect chain is not present.")

        if not hsts_present and ssl_info.get("present"):
            recommendations.append("HSTS header missing. Add Strict-Transport-Security.")
        elif hsts_present:
            recommendations.append("HSTS header is present.")

        if dns_records.get("TXT"):
            recommendations.append("TXT records exist. Review SPF, DKIM, and DMARC configuration.")

        if dns_records.get("MX"):
            recommendations.append("Mail exchange records found. Verify mail server security.")

        return list(dict.fromkeys(recommendations))
