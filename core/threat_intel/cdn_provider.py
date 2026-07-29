from __future__ import annotations

from typing import Any, Dict, Iterable, List, Tuple

from core.threat_intel.base_provider import ThreatIntelProvider

# (provider, DNS-name pattern) - matched against NS/CNAME/A record values.
DNS_PATTERNS: List[Tuple[str, str]] = [
    ("Cloudflare", "cloudflare"),
    ("Cloudflare", "cdn.cloudflare.net"),
    ("Akamai", "akamai"),
    ("Akamai", "akadns.net"),
    ("Akamai", "akamaiedge.net"),
    ("Fastly", "fastly"),
    ("Fastly", "fastly.net"),
    ("CloudFront", "cloudfront"),
    ("CloudFront", "amazonaws.com"),
]

# (provider, response header name) - a header CDNs commonly stamp on every response.
# Stronger evidence than a DNS name match, since it's observed directly on the target.
HEADER_PATTERNS: List[Tuple[str, str]] = [
    ("Cloudflare", "cf-ray"),
    ("Cloudflare", "cf-cache-status"),
    ("Fastly", "x-served-by"),
    ("Fastly", "x-fastly-request-id"),
    ("CloudFront", "x-amz-cf-id"),
    ("CloudFront", "x-amz-cf-pop"),
    ("Akamai", "x-akamai-transformed"),
]

DNS_MATCH_CONFIDENCE = 0.65
HEADER_MATCH_BONUS = 0.27
MAX_CONFIDENCE = 0.97


class CDNProvider(ThreatIntelProvider):
    """Detects CDN/reverse-proxy presence from DNS names and response headers already
    collected during the scan (Ders 27 item 5) - no extra requests of its own."""

    name = "cdn_detection"

    def lookup(self, indicator: str) -> Dict[str, Any]:  # pragma: no cover - see detect()
        return self.detect(dns_records={}, headers={})

    def detect(self, dns_records: Dict[str, List[str]], headers: Dict[str, str]) -> Dict[str, Any]:
        dns_hits = self._dns_hits(dns_records)
        header_hits = self._header_hits(headers)

        providers = sorted(set(dns_hits) | set(header_hits))
        if not providers:
            return {"detected": False, "providers": [], "confidence": 0.0, "evidence": []}

        confidence = 0.0
        evidence: List[str] = []
        for provider in providers:
            score = 0.0
            if provider in dns_hits:
                score = DNS_MATCH_CONFIDENCE
                evidence.append(f"DNS record matched {provider}")
            if provider in header_hits:
                score = min(MAX_CONFIDENCE, score + HEADER_MATCH_BONUS) if score else 0.9
                evidence.append(f"response header matched {provider}")
            confidence = max(confidence, score)

        return {
            "detected": True,
            "providers": providers,
            "confidence": round(confidence, 2),
            "evidence": evidence,
        }

    def _dns_hits(self, dns_records: Dict[str, List[str]]) -> Iterable[str]:
        candidates = []
        for record_type in ("NS", "CNAME", "A"):
            candidates.extend(dns_records.get(record_type, []))
        hits = set()
        for value in candidates:
            normalized = value.lower()
            for provider, pattern in DNS_PATTERNS:
                if pattern in normalized:
                    hits.add(provider)
        return hits

    def _header_hits(self, headers: Dict[str, str]) -> Iterable[str]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        hits = set()
        for provider, header_name in HEADER_PATTERNS:
            if header_name in normalized_headers:
                hits.add(provider)
        return hits
