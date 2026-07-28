from __future__ import annotations

from http.cookies import SimpleCookie
from typing import Any, Dict, List
from urllib.parse import urlparse

from risk.scoring import Scoring

SESSION_NAME_HINTS = ("sess", "sid", "auth", "login")
API_KEY_HEADER_HINTS = ("x-api-key", "apikey", "x-auth-token")


class SessionAnalyzer:
    """Session-cookie security (Secure/HttpOnly/SameSite/Path/Domain/Expiration, session
    vs. persistent) plus authentication-header/method detection (item 5).

    Scoped deliberately to cookies identified as session cookies by name - this is a
    narrower, session-specific pass distinct from analyzers/cookie_analyzer.py's blanket
    per-cookie check (part of the web_analysis module). Both can be enabled together;
    if a session cookie is missing Secure/HttpOnly/SameSite it will be flagged by both
    modules under different finding types, which is intentional (each module's report
    section is self-contained) but does mean the same underlying gap contributes to two
    module scores - disable one if you want a single count.
    """

    def analyze(self, response) -> Dict[str, Any]:
        is_https = urlparse(response.url).scheme == "https"
        headers = {key.lower(): value for key, value in response.headers.items()}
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
                is_session_cookie = any(hint in name.lower() for hint in SESSION_NAME_HINTS)
                secure = bool(morsel["secure"])
                http_only = bool(morsel["httponly"])
                same_site = morsel["samesite"] or None
                expires = morsel["expires"] or None
                max_age = morsel["max-age"] or None
                persistence = "persistent" if (expires or max_age) else "session"

                cookies.append(
                    {
                        "name": name,
                        "is_session_cookie": is_session_cookie,
                        "secure": secure,
                        "http_only": http_only,
                        "same_site": same_site,
                        "domain": morsel["domain"] or None,
                        "path": morsel["path"] or "/",
                        "expires": expires or None,
                        "max_age": max_age or None,
                        "persistence": persistence,
                    }
                )

                if not is_session_cookie:
                    continue

                if is_https and not secure:
                    findings.append(
                        self._finding(
                            "session_cookie_missing_secure",
                            f"Session cookie '{name}' missing Secure flag",
                            f"Session cookie '{name}' is set without Secure on an HTTPS site, so it "
                            "can be sent over plain HTTP.",
                            "High",
                            "Set the Secure attribute on session cookies served over HTTPS.",
                            name,
                        )
                    )
                if not http_only:
                    findings.append(
                        self._finding(
                            "session_cookie_missing_httponly",
                            f"Session cookie '{name}' missing HttpOnly flag",
                            f"Session cookie '{name}' is readable via JavaScript, increasing "
                            "XSS/session-theft impact.",
                            "High",
                            "Set the HttpOnly attribute on session cookies.",
                            name,
                        )
                    )
                if not same_site:
                    findings.append(
                        self._finding(
                            "session_cookie_missing_samesite",
                            f"Session cookie '{name}' missing SameSite attribute",
                            f"Session cookie '{name}' has no SameSite attribute, weakening CSRF protection.",
                            "Medium",
                            "Set SameSite=Lax or Strict on session cookies.",
                            name,
                        )
                    )

        auth_methods = self._detect_auth_methods(headers, cookies)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "cookies": cookies,
            "session_cookies_found": [c["name"] for c in cookies if c["is_session_cookie"]],
            "auth_methods": auth_methods,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _detect_auth_methods(self, headers: Dict[str, str], cookies: List[Dict[str, Any]]) -> List[str]:
        methods: List[str] = []
        www_auth = headers.get("www-authenticate", "").lower()
        authorization = headers.get("authorization", "").lower()

        if "basic" in www_auth or authorization.startswith("basic"):
            methods.append("Basic Authentication")
        if "digest" in www_auth:
            methods.append("Digest Authentication")
        if "bearer" in www_auth or authorization.startswith("bearer"):
            methods.append("Bearer Token")
        if "oauth" in www_auth:
            methods.append("OAuth")
        if any(hint in headers for hint in API_KEY_HEADER_HINTS):
            methods.append("API Key")
        if any(c["is_session_cookie"] for c in cookies):
            methods.append("Cookie Session")

        return sorted(set(methods))

    def _raw_set_cookie_headers(self, response) -> List[str]:
        raw = getattr(response, "raw", None)
        raw_headers = getattr(raw, "headers", None)
        if raw_headers is not None and hasattr(raw_headers, "getlist"):
            values = raw_headers.getlist("Set-Cookie")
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
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "Session",
            "confidence": 85,
            "metadata": {"cookie": cookie_name},
        }
