from __future__ import annotations

from typing import Any, Dict, List

from analyzers.auth_discovery import AuthDiscovery
from analyzers.csrf_detector import CSRFDetector
from analyzers.jwt_analyzer import JWTAnalyzer
from analyzers.login_form_analyzer import LoginFormAnalyzer
from analyzers.mfa_detector import MFADetector
from analyzers.password_policy_detector import PasswordPolicyDetector
from analyzers.session_analyzer import SessionAnalyzer

_EMPTY_SUB_REPORT: Dict[str, Any] = {
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}

# Fully-shaped placeholder used when modules.auth_session is disabled - see the matching
# comment in scanners/web_analysis.py for why bare {} placeholders are unsafe for Jinja's
# chained attribute access in the HTML report template.
EMPTY_AUTH_SESSION_REPORT: Dict[str, Any] = {
    "discovery": {
        "endpoints": [],
        "accessible_count": 0,
        "categories_found": [],
        "login_found": False,
        "registration_found": False,
        "logout_found": False,
        "recovery_found": False,
        **_EMPTY_SUB_REPORT,
    },
    "login_forms": {"forms": [], "login_form_found": False, **_EMPTY_SUB_REPORT},
    "session": {"cookies": [], "session_cookies_found": [], "auth_methods": [], **_EMPTY_SUB_REPORT},
    "jwt": {"detected": False, "tokens": [], **_EMPTY_SUB_REPORT},
    "csrf": {
        "protected": False,
        "hidden_token_forms": [],
        "meta_csrf_token_present": False,
        "anti_csrf_header_hint": False,
        "non_get_form_count": 0,
        **_EMPTY_SUB_REPORT,
    },
    "mfa": {"detected_methods": [], "mfa_detected": False, **_EMPTY_SUB_REPORT},
    "password_policy": {
        "policy_observed": False,
        "minimum_length": None,
        "uppercase_required": False,
        "special_character_required": False,
        "number_required": False,
        **_EMPTY_SUB_REPORT,
    },
    "summary": {
        "login_page": "Not Found",
        "session": "None",
        "jwt": "Not Detected",
        "csrf": "Not Detected",
        "mfa": "Not Detected",
    },
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class AuthSessionEngine:
    """Orchestrates the Ders 19 "Authentication & Session Security Analyzer" sub-analyzers.

    Discovers auth-related endpoints (login/registration/logout/recovery/account), parses
    login forms, evaluates session-cookie security + auth mechanism, structurally decodes
    any JWTs found, checks for CSRF protection signals, and looks for passive MFA /
    password-policy hints.
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.auth_discovery = AuthDiscovery(client, threads=threads)
        self.login_form_analyzer = LoginFormAnalyzer(client, threads=min(5, threads))
        self.session_analyzer = SessionAnalyzer()
        self.jwt_analyzer = JWTAnalyzer()
        self.csrf_detector = CSRFDetector()
        self.mfa_detector = MFADetector()
        self.password_policy_detector = PasswordPolicyDetector()

    def analyze(self, base_url: str, response, soup) -> Dict[str, Any]:
        discovery = self.auth_discovery.analyze(base_url)
        login_urls = [
            item["url"]
            for item in discovery["endpoints"]
            if item["accessible"] and item["category"] == "login"
        ]

        login_forms = self.login_form_analyzer.analyze(base_url, soup, login_urls)
        session = self.session_analyzer.analyze(response)

        cookies = {cookie.name: cookie.value for cookie in response.cookies}
        headers = dict(response.headers)
        jwt = self.jwt_analyzer.analyze(cookies, headers, response.text)
        csrf = self.csrf_detector.analyze(soup, response.text)
        mfa = self.mfa_detector.analyze(response.text)
        password_policy = self.password_policy_detector.analyze(soup, response.text)

        sub_reports = [discovery, login_forms, session, jwt, csrf, mfa, password_policy]
        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        summary = {
            "login_page": "Found" if discovery["login_found"] else "Not Found",
            "session": "Cookie" if session["session_cookies_found"] else "None",
            "jwt": "Detected" if jwt["detected"] else "Not Detected",
            "csrf": "Present" if csrf["protected"] else "Not Detected",
            "mfa": "Detected" if mfa["mfa_detected"] else "Not Detected",
        }

        return {
            "discovery": discovery,
            "login_forms": login_forms,
            "session": session,
            "jwt": jwt,
            "csrf": csrf,
            "mfa": mfa,
            "password_policy": password_policy,
            "summary": summary,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
