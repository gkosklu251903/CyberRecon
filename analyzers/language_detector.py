from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

# Purely informational (no risk scoring) - programming-language guesses feed the
# confidence/version-extraction reporting in item 9/10, not the risk engine.
LANGUAGE_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "PHP": {
        "header_hints": {"x-powered-by": r"php"},
        "cookie_patterns": [r"^PHPSESSID$"],
        "extension_patterns": [r"\.php(?:[?\"'#]|$)"],
    },
    "Python": {
        "header_hints": {"server": r"werkzeug|gunicorn|uvicorn|daphne"},
        "cookie_patterns": [r"^csrftoken$", r"^sessionid$"],
        "extension_patterns": [r"\.py(?:[?\"'#]|$)"],
    },
    "Java": {
        "header_hints": {"server": r"tomcat|jetty|undertow", "x-application-context": r".*"},
        "cookie_patterns": [r"^JSESSIONID$"],
        "extension_patterns": [r"\.jsp(?:[?\"'#]|$)", r"\.do(?:[?\"'#]|$)"],
    },
    "Node.js": {
        "header_hints": {"x-powered-by": r"express", "server": r"\bnode\b"},
        "cookie_patterns": [r"^connect\.sid$"],
        "extension_patterns": [],
    },
    "C#": {
        "header_hints": {
            "server": r"kestrel|microsoft-iis",
            "x-powered-by": r"asp\.net",
            "x-aspnet-version": r".*",
        },
        "cookie_patterns": [r"^\.aspnetcore\.", r"^asp\.net_sessionid$"],
        "extension_patterns": [r"\.aspx(?:[?\"'#]|$)", r"\.asmx(?:[?\"'#]|$)"],
    },
    "Ruby": {
        "header_hints": {"server": r"puma|unicorn|webrick|passenger"},
        "cookie_patterns": [r"_session$"],
        "extension_patterns": [r"\.rb(?:[?\"'#]|$)"],
    },
    "Go": {
        "header_hints": {"server": r"^go-http-server|golang"},
        "cookie_patterns": [],
        "extension_patterns": [],
    },
}


class LanguageDetector:
    """Guesses the backend programming language from headers, cookies, and URL extensions."""

    def analyze(self, headers: Dict[str, str], html: str, cookie_names: List[str]) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}

        scores: Dict[str, int] = {}
        for name, signature in LANGUAGE_SIGNATURES.items():
            score = 0
            for header_name, pattern in signature["header_hints"].items():
                value = normalized_headers.get(header_name)
                if value and re.search(pattern, value, re.IGNORECASE):
                    score += 3
            for cookie in cookie_names:
                if any(re.search(pattern, cookie, re.IGNORECASE) for pattern in signature["cookie_patterns"]):
                    score += 2
                    break
            for pattern in signature["extension_patterns"]:
                if re.search(pattern, html, re.IGNORECASE):
                    score += 1
                    break
            if score > 0:
                scores[name] = score

        detected = self._pick_best(scores)

        return {
            "detected": detected["name"] if detected else None,
            "confidence": detected["confidence"] if detected else 0,
            "candidates": [{"name": name, "score": score} for name, score in scores.items()],
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _pick_best(self, scores: Dict[str, int]) -> Optional[Dict[str, Any]]:
        if not scores:
            return None
        best_name = max(scores, key=lambda name: scores[name])
        confidence = min(90, 30 + scores[best_name] * 15)
        return {"name": best_name, "confidence": confidence}
