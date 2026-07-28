from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin

from bs4 import BeautifulSoup

USERNAME_HINTS = ("user", "email", "login", "identifier")
REMEMBER_HINTS = ("remember", "keep", "stay")
CSRF_NAME_HINTS = ("csrf", "token", "_token", "authenticity_token", "nonce")


class LoginFormAnalyzer:
    """Parses login forms found on the main page and any discovered login-category pages:
    method, action, username/password field names, remember-me, CSRF token presence.

    Purely descriptive (item 2) - CSRF risk scoring lives in csrf_detector.py so it isn't
    counted twice.
    """

    def __init__(self, client, threads: int = 5) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, base_url: str, soup, extra_page_urls: List[str]) -> Dict[str, Any]:
        forms = self._extract_login_forms(base_url, soup)

        for page_url, page_soup in self._fetch_pages(extra_page_urls):
            forms.extend(self._extract_login_forms(page_url, page_soup))

        deduped = list({(f["method"], f["action"]): f for f in forms}.values())

        return {
            "forms": deduped,
            "login_form_found": len(deduped) > 0,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _fetch_pages(self, urls: List[str]) -> List[Tuple[str, Any]]:
        results: List[Tuple[str, Any]] = []
        if not urls:
            return results
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._fetch_one, url): url for url in urls}
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    results.append(result)
        return results

    def _fetch_one(self, url: str) -> Optional[Tuple[str, Any]]:
        try:
            response, _ = self.client.get(url)
        except Exception:
            return None
        if response.status_code != 200:
            return None
        return (url, BeautifulSoup(response.text, "lxml"))

    def _extract_login_forms(self, page_url: str, soup) -> List[Dict[str, Any]]:
        forms: List[Dict[str, Any]] = []
        for form in soup.find_all("form"):
            inputs = form.find_all("input")
            password_inputs = [inp for inp in inputs if (inp.get("type") or "").lower() == "password"]
            if not password_inputs:
                continue

            username_field = None
            for inp in inputs:
                input_type = (inp.get("type") or "text").lower()
                name = (inp.get("name") or "").lower()
                if input_type in {"text", "email"} and any(hint in name for hint in USERNAME_HINTS):
                    username_field = inp.get("name")
                    break

            remember_me = any(
                any(hint in (inp.get("name") or "").lower() for hint in REMEMBER_HINTS)
                for inp in inputs
                if (inp.get("type") or "").lower() == "checkbox"
            )

            csrf_token_field = None
            for inp in inputs:
                if (inp.get("type") or "").lower() != "hidden":
                    continue
                name = (inp.get("name") or "").lower()
                if any(hint in name for hint in CSRF_NAME_HINTS):
                    csrf_token_field = inp.get("name")
                    break

            method = (form.get("method") or "GET").upper()
            action = urljoin(page_url, form.get("action") or "")

            forms.append(
                {
                    "page_url": page_url,
                    "method": method,
                    "action": action,
                    "username_field": username_field,
                    "password_field": password_inputs[0].get("name"),
                    "remember_me": remember_me,
                    "has_csrf_token": csrf_token_field is not None,
                    "csrf_token_field": csrf_token_field,
                }
            )
        return forms
