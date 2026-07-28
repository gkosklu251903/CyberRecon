from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from risk.scoring import Scoring

CSRF_NAME_HINTS = ("csrf", "_token", "authenticity_token", "nonce")
CSRF_META_NAMES = ("csrf-token", "csrf-param", "_token")
CSRF_HEADER_NAME_PATTERN = re.compile(r"x-csrf-token|x-xsrf-token", re.IGNORECASE)


class CSRFDetector:
    """Looks for CSRF protection signals: hidden form token, anti-CSRF meta tag, or a
    custom anti-CSRF header referenced in inline JS."""

    def analyze(self, soup, html: str) -> Dict[str, Any]:
        hidden_token_forms = self._forms_with_hidden_token(soup)
        meta_token = self._meta_csrf_token(soup)
        header_hint = bool(CSRF_HEADER_NAME_PATTERN.search(html))

        non_get_forms = [
            form for form in soup.find_all("form") if (form.get("method") or "GET").upper() != "GET"
        ]

        protected = bool(hidden_token_forms or meta_token or header_hint)

        findings: List[Dict[str, Any]] = []
        if non_get_forms and not protected:
            findings.append(
                {
                    "type": "csrf_protection_not_detected",
                    "title": "No CSRF protection detected",
                    "description": f"{len(non_get_forms)} non-GET form(s) were found but no hidden CSRF "
                    "token, anti-CSRF meta tag, or anti-CSRF header reference was detected.",
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": "Verify CSRF protection is implemented (synchronizer token, "
                    "double-submit cookie, or SameSite=Strict session cookies).",
                    "category": "CSRF",
                    "confidence": 55,
                    "metadata": {"non_get_forms": len(non_get_forms)},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "protected": protected,
            "hidden_token_forms": hidden_token_forms,
            "meta_csrf_token_present": meta_token is not None,
            "anti_csrf_header_hint": header_hint,
            "non_get_form_count": len(non_get_forms),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _forms_with_hidden_token(self, soup) -> List[Dict[str, Any]]:
        results = []
        for form in soup.find_all("form"):
            for inp in form.find_all("input"):
                if (inp.get("type") or "").lower() != "hidden":
                    continue
                name = (inp.get("name") or "").lower()
                if any(hint in name for hint in CSRF_NAME_HINTS):
                    results.append(
                        {
                            "action": form.get("action") or "",
                            "method": (form.get("method") or "GET").upper(),
                            "token_field": inp.get("name"),
                        }
                    )
                    break
        return results

    def _meta_csrf_token(self, soup) -> Optional[str]:
        for meta_name in CSRF_META_NAMES:
            tag = soup.find("meta", attrs={"name": lambda value: value and value.lower() == meta_name})
            if tag and tag.get("content"):
                return meta_name
        return None
