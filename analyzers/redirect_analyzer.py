from __future__ import annotations

from typing import Any, Dict, List
from urllib.parse import urlparse

from risk.scoring import Scoring


class RedirectAnalyzer:
    """Reconstructs the redirect chain that led to the final response."""

    def analyze(self, response) -> Dict[str, Any]:
        chain: List[Dict[str, Any]] = []
        for hop in list(response.history) + [response]:
            chain.append(
                {
                    "url": hop.url,
                    "status_code": hop.status_code,
                    "scheme": urlparse(hop.url).scheme,
                }
            )

        starts_http = chain[0]["scheme"] == "http" if chain else False
        ends_https = chain[-1]["scheme"] == "https" if chain else False

        findings: List[Dict[str, Any]] = []
        if starts_http and not ends_https:
            findings.append(
                {
                    "type": "no_https_upgrade",
                    "title": "No automatic upgrade to HTTPS",
                    "description": "The site was requested over HTTP and never redirected to HTTPS.",
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": "Redirect all HTTP requests to HTTPS.",
                    "category": "Redirect",
                    "confidence": 90,
                    "metadata": {"chain": [hop["url"] for hop in chain]},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "chain": chain,
            "hops": max(len(chain) - 1, 0),
            "starts_http": starts_http,
            "ends_https": ends_https,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
