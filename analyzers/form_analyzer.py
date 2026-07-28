from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from risk.scoring import Scoring

LOGIN_CANDIDATE_PATHS = [
    "/login",
    "/signin",
    "/admin",
    "/auth",
    "/wp-login.php",
    "/user/login",
    "/account/login",
]
CSRF_NAME_HINTS = ("csrf", "token", "_token", "authenticity_token")


class FormAnalyzer:
    """Discovers HTML forms (with a login-form heuristic) and probes common login endpoints."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, soup, base_url: str) -> Dict[str, Any]:
        forms: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        is_https = urlparse(base_url).scheme == "https"

        for form in soup.find_all("form"):
            method = (form.get("method") or "GET").upper()
            action = urljoin(base_url, form.get("action") or "")
            inputs = form.find_all("input")
            has_password = any((inp.get("type") or "").lower() == "password" for inp in inputs)
            has_csrf_token = any(
                any(hint in (inp.get("name") or "").lower() for hint in CSRF_NAME_HINTS)
                for inp in inputs
                if (inp.get("type") or "").lower() == "hidden"
            )

            forms.append(
                {
                    "method": method,
                    "action": action,
                    "input_count": len(inputs),
                    "has_password_field": has_password,
                    "has_csrf_token": has_csrf_token,
                    "is_login_form": has_password,
                }
            )

            if has_password and not is_https:
                findings.append(
                    {
                        "type": "cleartext_login_form",
                        "title": "Login form submitted over plain HTTP",
                        "description": f"Form posting to {action} has a password field but the page is not HTTPS.",
                        "severity": "High",
                        "risk_score": Scoring.severity_to_score("High"),
                        "recommendation": "Serve login forms exclusively over HTTPS.",
                        "category": "Form",
                        "confidence": 90,
                        "metadata": {"action": action, "method": method},
                    }
                )
            if has_password and method != "POST":
                findings.append(
                    {
                        "type": "login_form_not_post",
                        "title": "Login form does not use POST",
                        "description": f"Form posting to {action} submits credentials via {method}.",
                        "severity": "Medium",
                        "risk_score": Scoring.severity_to_score("Medium"),
                        "recommendation": "Submit credentials via POST so they are not logged in URLs/history.",
                        "category": "Form",
                        "confidence": 85,
                        "metadata": {"action": action, "method": method},
                    }
                )
            if has_password and not has_csrf_token:
                findings.append(
                    {
                        "type": "login_form_no_csrf_token",
                        "title": "Login form has no visible CSRF token",
                        "description": f"Form posting to {action} has no hidden CSRF-looking input field.",
                        "severity": "Low",
                        "risk_score": Scoring.severity_to_score("Low"),
                        "recommendation": "Verify CSRF protection is implemented for this form.",
                        "category": "Form",
                        "confidence": 50,
                        "metadata": {"action": action, "method": method},
                    }
                )

        login_pages = self._probe_login_pages(base_url)

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "forms": forms,
            "login_forms_count": sum(1 for f in forms if f["is_login_form"]),
            "login_pages": login_pages,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe_login_pages(self, base_url: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self._probe_one, base_url, path): path for path in LOGIN_CANDIDATE_PATHS
            }
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
        return sorted(results, key=lambda item: item["path"])

    def _probe_one(self, base_url: str, path: str) -> Dict[str, Any] | None:
        url = urljoin(base_url, path)
        try:
            response, _ = self.client.get(url)
        except Exception:
            return None
        if response.status_code in {200, 301, 302, 401, 403}:
            return {"path": path, "url": url, "status_code": response.status_code}
        return None
