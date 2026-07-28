from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from risk.scoring import Scoring

# Passive-only: everything here reads from the main page response already fetched by the
# scanner (headers, cookies already set, HTML body) - no extra requests are issued.
BACKEND_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "Laravel": {
        "cookie_patterns": [r"laravel_session", r"^XSRF-TOKEN$"],
        "header_hints": {},
        "html_patterns": [r"laravel"],
    },
    "Django": {
        "cookie_patterns": [r"^csrftoken$", r"^sessionid$", r"^django_"],
        "header_hints": {"server": r"wsgiserver|gunicorn|daphne"},
        "html_patterns": [r"csrfmiddlewaretoken", r"django"],
    },
    "Flask": {
        "cookie_patterns": [r"^session$"],
        "header_hints": {"server": r"werkzeug"},
        "html_patterns": [r"\bflask\b"],
    },
    "FastAPI": {
        "cookie_patterns": [],
        "header_hints": {"server": r"uvicorn"},
        "html_patterns": [r"fastapi", r"/redoc\b"],
    },
    "Express.js": {
        "cookie_patterns": [r"^connect\.sid$"],
        "header_hints": {"x-powered-by": r"express"},
        "html_patterns": [r"\bexpress\b"],
    },
    "ASP.NET Core": {
        "cookie_patterns": [r"^\.AspNetCore\."],
        "header_hints": {"server": r"kestrel", "x-powered-by": r"asp\.net"},
        "html_patterns": [r"__viewstate", r"asp\.net"],
    },
    "Spring Boot": {
        "cookie_patterns": [r"^JSESSIONID$"],
        "header_hints": {"x-application-context": r".*"},
        "html_patterns": [r"whitelabel error page", r"\bspring\b"],
    },
    "Ruby on Rails": {
        "cookie_patterns": [r"_session$"],
        "header_hints": {"x-runtime": r".*", "server": r"puma|unicorn|passenger"},
        "html_patterns": [r"\brails\b", r"data-turbo-track"],
    },
    "Phoenix": {
        "cookie_patterns": [r"_key$"],
        "header_hints": {},
        "html_patterns": [r"\bphoenix\b", r"phx-"],
    },
    "NestJS": {
        "cookie_patterns": [],
        "header_hints": {},
        "html_patterns": [r"\bnestjs\b"],
    },
}

# Header names whose *value itself* being visible is an information-disclosure concern,
# independent of which framework it names.
DISCLOSURE_HEADERS = ("x-powered-by", "x-application-context", "x-runtime")

# Best-effort "latest known" major.minor, only used when a version can actually be
# extracted (rare for backend frameworks via passive signals alone).
LATEST_VERSIONS: Dict[str, tuple] = {
    "Laravel": (11, 0),
    "Django": (5, 0),
    "Express.js": (4, 19),
    "Spring Boot": (3, 2),
    "Ruby on Rails": (7, 1),
    "ASP.NET Core": (8, 0),
}


class BackendDetector:
    """Infers the backend web framework from headers, cookie names, and HTML markers."""

    def analyze(self, headers: Dict[str, str], html: str, cookie_names: List[str]) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        lowered_html = html.lower()

        candidates: Dict[str, Dict[str, Any]] = {}
        disclosed_via_header = False

        for name, signature in BACKEND_SIGNATURES.items():
            evidence: List[str] = []

            for cookie in cookie_names:
                if any(re.search(pattern, cookie, re.IGNORECASE) for pattern in signature["cookie_patterns"]):
                    evidence.append("cookie")
                    break

            for header_name, pattern in signature["header_hints"].items():
                value = normalized_headers.get(header_name)
                if value and re.search(pattern, value, re.IGNORECASE):
                    evidence.append(f"header:{header_name}")
                    if header_name in DISCLOSURE_HEADERS:
                        disclosed_via_header = True

            for pattern in signature["html_patterns"]:
                if re.search(pattern, lowered_html, re.IGNORECASE):
                    evidence.append("html")
                    break

            if evidence:
                candidates[name] = {"evidence": evidence}

        detected = self._pick_best(candidates, normalized_headers)
        findings = self._build_findings(detected, disclosed_via_header)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected": detected["name"] if detected else None,
            "version": detected["version"] if detected else None,
            "version_status": detected["version_status"] if detected else None,
            "confidence": detected["confidence"] if detected else 0,
            "candidates": [
                {"name": name, "evidence": sorted(set(info["evidence"]))} for name, info in candidates.items()
            ],
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _pick_best(
        self, candidates: Dict[str, Dict[str, Any]], headers: Dict[str, str]
    ) -> Optional[Dict[str, Any]]:
        if not candidates:
            return None

        def score(info: Dict[str, Any]) -> int:
            return len(set(info["evidence"]))

        best_name = max(candidates, key=lambda name: score(candidates[name]))
        info = candidates[best_name]
        confidence = min(90, 40 + score(info) * 20)
        version = self._extract_version(best_name, headers)
        version_status = self._classify_version(best_name, version)

        return {
            "name": best_name,
            "version": version,
            "version_status": version_status,
            "confidence": confidence,
        }

    def _extract_version(self, name: str, headers: Dict[str, str]) -> Optional[str]:
        # Anchor the version search right after the framework-name occurrence, not
        # anywhere in the header, so an unrelated number elsewhere in the value
        # (e.g. a proxy banner ahead of it) can't be picked up instead.
        token = name.split(".")[0].lower()
        for value in headers.values():
            match = re.search(re.escape(token), value, re.IGNORECASE)
            if not match:
                continue
            tail = value[match.end() : match.end() + 20]
            version_match = re.match(r"[/\s]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", tail)
            if version_match:
                return version_match.group(1)
        return None

    def _classify_version(self, name: str, version: Optional[str]) -> str:
        if not version:
            return "unknown"
        parts = version.split(".")
        try:
            major, minor = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            return "unknown"
        latest = LATEST_VERSIONS.get(name)
        if latest and (major, minor) < latest:
            return "outdated"
        return "current"

    def _build_findings(
        self, detected: Optional[Dict[str, Any]], disclosed_via_header: bool
    ) -> List[Dict[str, Any]]:
        if not detected:
            return []

        findings: List[Dict[str, Any]] = []
        name = detected["name"]

        if detected["version_status"] == "outdated":
            findings.append(
                self._finding(
                    "backend_framework_outdated_version",
                    f"{name} appears to be running an outdated version",
                    f"Detected {name} {detected['version']}, which is behind the latest known release.",
                    "High",
                    f"Update {name} to a currently supported version.",
                    75,
                )
            )

        if disclosed_via_header:
            findings.append(
                self._finding(
                    "backend_framework_disclosure",
                    f"Backend framework disclosed via response header ({name})",
                    "A response header directly names the backend framework, simplifying "
                    "reconnaissance and exploit targeting.",
                    "Low",
                    "Suppress or rewrite framework-identifying headers (e.g. X-Powered-By) in production.",
                    70,
                )
            )

        return findings

    def _finding(
        self,
        finding_type: str,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        confidence: int,
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "Framework",
            "confidence": confidence,
            "metadata": {},
        }
