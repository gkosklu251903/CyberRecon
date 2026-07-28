from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Any, Dict, List
from urllib.parse import urlparse

from risk.scoring import Scoring

SESSION_NAME_HINTS = ("sess", "sid", "auth", "token", "login")


class CookieAnalyzer:
    """Evaluates Set-Cookie security attributes: Secure, HttpOnly, SameSite, Domain, Path."""

    def analyze(self, response) -> Dict[str, Any]:
        is_https = urlparse(response.url).scheme == "https"
        raw_values = self._raw_set_cookie_headers(response)

        cookies: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []

        for raw_value in raw_values:
            parsed = SimpleCookie()
            try:
                parsed.load(raw_value)
            except Exception:
                continue

            for name, morsel in parsed.items():
                secure = bool(morsel["secure"])
                http_only = bool(morsel["httponly"])
                same_site = morsel["samesite"] or None
                is_session_like = any(hint in name.lower() for hint in SESSION_NAME_HINTS)

                cookies.append(
                    {
                        "name": name,
                        "secure": secure,
                        "http_only": http_only,
                        "same_site": same_site,
                        "domain": morsel["domain"] or None,
                        "path": morsel["path"] or "/",
                    }
                )

                confidence = 90 if is_session_like else 60

                if is_https and not secure:
                    findings.append(
                        self._finding(
                            "missing_secure_cookie",
                            f"Cookie '{name}' missing Secure flag",
                            f"Cookie '{name}' is set without Secure on an HTTPS site, so it can be sent over HTTP.",
                            "High",
                            "Set the Secure attribute on all cookies served over HTTPS.",
                            name,
                            confidence,
                        )
                    )
                if not http_only:
                    findings.append(
                        self._finding(
                            "missing_httponly_cookie",
                            f"Cookie '{name}' missing HttpOnly flag",
                            f"Cookie '{name}' is readable via JavaScript, increasing XSS/session-theft impact.",
                            "High" if is_session_like else "Medium",
                            "Set the HttpOnly attribute so cookies are inaccessible to client-side scripts.",
                            name,
                            confidence,
                        )
                    )
                if not same_site:
                    findings.append(
                        self._finding(
                            "missing_samesite_cookie",
                            f"Cookie '{name}' missing SameSite attribute",
                            f"Cookie '{name}' has no SameSite attribute, weakening CSRF protection.",
                            "Medium",
                            "Set SameSite=Lax or Strict on cookies that don't need cross-site delivery.",
                            name,
                            confidence,
                        )
                    )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "cookies": cookies,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _raw_set_cookie_headers(self, response) -> List[str]:
        raw = getattr(response, "raw", None)
        headers = getattr(raw, "headers", None)
        if headers is not None and hasattr(headers, "getlist"):
            values = headers.getlist("Set-Cookie")
            if values:
                return values
        single = response.headers.get("Set-Cookie")
        return [single] if single else []

    def _finding(
        self,
        finding_type: str,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        cookie_name: str,
        confidence: int,
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "Cookie",
            "confidence": confidence,
            "metadata": {"cookie": cookie_name},
        }
