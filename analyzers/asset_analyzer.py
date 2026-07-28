from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from risk.scoring import Scoring

FONT_EXTENSIONS = (".woff2", ".woff", ".ttf", ".otf", ".eot")

KNOWN_SERVICES = {
    "fonts.googleapis.com": "Google Fonts",
    "fonts.gstatic.com": "Google Fonts",
    "cdnjs.cloudflare.com": "cdnjs",
    "cloudflare.com": "Cloudflare",
    "cdn.jsdelivr.net": "jsDelivr",
    "unpkg.com": "unpkg",
    "www.google-analytics.com": "Google Analytics",
    "www.googletagmanager.com": "Google Tag Manager",
    "connect.facebook.net": "Facebook Pixel",
    "platform.twitter.com": "Twitter",
}


class AssetAnalyzer:
    """Catalogs page assets (CSS/JS/images/fonts) and the external domains they're served from."""

    def analyze(self, soup, base_url: str) -> Dict[str, Any]:
        base_host = urlparse(base_url).hostname or ""

        css = self._unique_urls(
            urljoin(base_url, link.get("href"))
            for link in soup.find_all("link", rel=lambda v: v and "stylesheet" in v.lower())
            if link.get("href")
        )
        js = self._unique_urls(
            urljoin(base_url, script.get("src")) for script in soup.find_all("script") if script.get("src")
        )
        images = self._unique_urls(
            urljoin(base_url, img.get("src")) for img in soup.find_all("img") if img.get("src")
        )
        fonts = self._unique_urls(
            urljoin(base_url, link.get("href"))
            for link in soup.find_all("link")
            if link.get("href") and link.get("href").lower().endswith(FONT_EXTENSIONS)
        )

        all_urls = css + js + images + fonts
        external_domains: List[str] = sorted(
            {
                urlparse(url).hostname
                for url in all_urls
                if urlparse(url).hostname and urlparse(url).hostname != base_host
            }
        )
        known_services = sorted(
            {KNOWN_SERVICES[domain] for domain in external_domains if domain in KNOWN_SERVICES}
        )

        insecure_assets = [url for url in all_urls if urlparse(url).scheme == "http"]
        findings: List[Dict[str, Any]] = []
        if insecure_assets and urlparse(base_url).scheme == "https":
            findings.append(
                {
                    "type": "mixed_content_asset",
                    "title": "Mixed content: assets loaded over HTTP",
                    "description": f"{len(insecure_assets)} asset(s) load over plain HTTP on an HTTPS page.",
                    "severity": "Low",
                    "risk_score": Scoring.severity_to_score("Low"),
                    "recommendation": "Serve all page assets (CSS/JS/images/fonts) over HTTPS.",
                    "category": "Asset",
                    "confidence": 80,
                    "metadata": {"assets": insecure_assets[:20]},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "assets": {"css": css, "js": js, "images": images, "fonts": fonts},
            "external_domains": external_domains,
            "known_services": known_services,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _unique_urls(self, urls) -> List[str]:
        seen = set()
        result = []
        for url in urls:
            if url not in seen:
                seen.add(url)
                result.append(url)
        return result
