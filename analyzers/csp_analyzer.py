from __future__ import annotations

from typing import Any, Dict, List

from risk.scoring import Scoring


class CSPAnalyzer:
    """Parses Content-Security-Policy directive-by-directive and flags weak configurations.

    Complements HeadersAnalyzer's shallow presence check: this only emits findings for a
    CSP that is *present but weak*, to avoid double-reporting a fully-missing CSP.
    """

    def analyze(self, headers: Dict[str, str]) -> Dict[str, Any]:
        raw = headers.get("Content-Security-Policy")
        if not raw:
            return {
                "present": False,
                "directives": {},
                "issues": [],
                "total_risk_score": 0,
                "recommendations": [],
                "decision_payload": {"findings": [], "total_risk_score": 0},
            }

        directives = self._parse(raw)
        issues: List[str] = []

        default_src = directives.get("default-src", [])
        script_src = directives.get("script-src", default_src)
        object_src = directives.get("object-src", default_src)

        if "default-src" not in directives:
            issues.append("Missing default-src directive")
        if any(source in ("*", "http:", "https:") for source in script_src):
            issues.append("script-src allows a broad wildcard source")
        if any(source in ("'unsafe-inline'", "'unsafe-eval'") for source in script_src):
            issues.append("script-src allows unsafe-inline/unsafe-eval")
        if "'none'" not in object_src:
            issues.append("object-src not restricted to 'none'")
        if "frame-ancestors" not in directives:
            issues.append("Missing frame-ancestors directive (clickjacking protection)")

        findings: List[Dict[str, Any]] = []
        if issues:
            findings.append(
                {
                    "type": "weak_csp",
                    "title": "Weak Content-Security-Policy",
                    "description": "CSP is present but has weaknesses: " + "; ".join(issues) + ".",
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": "Tighten CSP directives: avoid wildcards/unsafe-inline, set "
                    "object-src 'none' and a restrictive frame-ancestors.",
                    "category": "CSP",
                    "confidence": 85,
                    "metadata": {"issues": issues},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "present": True,
            "directives": directives,
            "issues": issues,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _parse(self, raw: str) -> Dict[str, List[str]]:
        directives: Dict[str, List[str]] = {}
        for directive in raw.split(";"):
            parts = directive.strip().split()
            if not parts:
                continue
            name = parts[0].lower()
            directives.setdefault(name, parts[1:])
        return directives
