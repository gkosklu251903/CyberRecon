from __future__ import annotations

from typing import Any, Dict, List

from risk.scoring import Scoring

RATE_LIMIT_HEADERS = (
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
    "ratelimit-limit",
    "ratelimit-remaining",
    "retry-after",
)


class RateLimitAnalyzer:
    """Reads rate-limiting headers off discovered, accessible API endpoints."""

    def analyze(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        accessible = [endpoint for endpoint in endpoints if endpoint.get("accessible")]
        per_endpoint: List[Dict[str, Any]] = []
        any_present = False

        for endpoint in accessible:
            headers = {key.lower(): value for key, value in endpoint.get("headers", {}).items()}
            present = {name: headers[name] for name in RATE_LIMIT_HEADERS if name in headers}
            if present:
                any_present = True
            per_endpoint.append({"path": endpoint["path"], "headers": present})

        findings: List[Dict[str, Any]] = []
        if accessible and not any_present:
            findings.append(
                {
                    "type": "missing_rate_limit_headers",
                    "title": "No rate-limiting headers observed on API endpoints",
                    "description": "None of the accessible API endpoints returned X-RateLimit-*, "
                    "RateLimit-*, or Retry-After headers.",
                    "severity": "Low",
                    "risk_score": Scoring.severity_to_score("Low"),
                    "recommendation": "Confirm the API enforces rate limiting server-side even if it "
                    "is not advertised via response headers.",
                    "category": "API",
                    "confidence": 50,
                    "metadata": {},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)
        return {
            "endpoints": per_endpoint,
            "rate_limit_headers_present": any_present,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
