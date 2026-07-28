from __future__ import annotations

from typing import Any, Dict, List, Set

from risk.scoring import Scoring

API_KEY_HEADER_HINTS = ("x-api-key", "apikey", "x-auth-token")
SESSION_COOKIE_HINTS = ("session", "sid", "auth")


class AuthDetector:
    """Infers the authentication mechanism guarding API endpoints from response headers/status.

    Passive only: reads headers already collected by APIDiscovery, no extra requests.
    """

    def analyze(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        mechanisms: Set[str] = set()
        protected_count = 0

        for endpoint in endpoints:
            headers = {key.lower(): value for key, value in endpoint.get("headers", {}).items()}
            mechanisms.update(self._mechanisms_from_headers(headers))
            if endpoint.get("status_code") in (401, 403):
                protected_count += 1

        accessible_count = sum(1 for endpoint in endpoints if endpoint.get("accessible"))
        findings: List[Dict[str, Any]] = []
        if accessible_count > 0 and protected_count == 0 and not mechanisms:
            findings.append(
                {
                    "type": "missing_authentication",
                    "title": "No authentication mechanism detected on discovered API endpoints",
                    "description": "None of the discovered API endpoints returned an authentication "
                    "challenge (401/403, WWW-Authenticate) or an API-key/session indicator.",
                    "severity": "High",
                    "risk_score": Scoring.severity_to_score("High"),
                    "recommendation": "Verify that API endpoints require appropriate authentication and "
                    "are not unintentionally left open.",
                    "category": "API",
                    "confidence": 55,
                    "metadata": {},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)
        return {
            "mechanisms": sorted(mechanisms),
            "protected_endpoint_count": protected_count,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _mechanisms_from_headers(self, headers: Dict[str, str]) -> Set[str]:
        mechanisms: Set[str] = set()
        www_auth = headers.get("www-authenticate", "").lower()
        if "basic" in www_auth:
            mechanisms.add("Basic Auth")
        if "bearer" in www_auth:
            mechanisms.add("Bearer Token")
        if "digest" in www_auth:
            mechanisms.add("Digest Auth")

        set_cookie = headers.get("set-cookie", "").lower()
        if set_cookie and any(hint in set_cookie for hint in SESSION_COOKIE_HINTS):
            mechanisms.add("Session Cookie")

        if any(hint in headers for hint in API_KEY_HEADER_HINTS):
            mechanisms.add("API Key")

        return mechanisms
