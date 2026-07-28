from __future__ import annotations

from typing import Any, Dict, List

from analyzers.cms_detector import CMSDetector
from analyzers.database_fingerprint import DatabaseFingerprint
from analyzers.framework_detector import FrameworkDetector
from analyzers.language_detector import LanguageDetector
from analyzers.server_detector import ServerDetector
from analyzers.waf_detector import WAFDetector

_EMPTY_SUB_REPORT: Dict[str, Any] = {
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}

# Fully-shaped placeholder used when modules.tech_fingerprint is disabled - see the
# matching comment in scanners/web_analysis.py for why bare {} placeholders are unsafe
# for Jinja's chained attribute access in the HTML report template.
EMPTY_TECH_FINGERPRINT_REPORT: Dict[str, Any] = {
    "cms": {
        "detected": None,
        "version": None,
        "version_status": None,
        "confidence": 0,
        "candidates": [],
        **_EMPTY_SUB_REPORT,
    },
    "frameworks": {
        "backend": {
            "detected": None,
            "version": None,
            "version_status": None,
            "confidence": 0,
            "candidates": [],
            **_EMPTY_SUB_REPORT,
        },
        "frontend": {"detected": [], **_EMPTY_SUB_REPORT},
        **_EMPTY_SUB_REPORT,
    },
    "language": {"detected": None, "confidence": 0, "candidates": [], **_EMPTY_SUB_REPORT},
    "server": {"server": None, "cdn": [], **_EMPTY_SUB_REPORT},
    "waf": {"detected": [], **_EMPTY_SUB_REPORT},
    "database": {"detected_from_errors": [], "inferred": None, **_EMPTY_SUB_REPORT},
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class TechFingerprintEngine:
    """Orchestrates the Ders 18 "CMS & Framework Detection Engine" sub-analyzers.

    Detects CMS, backend/frontend framework, programming language, web server,
    CDN/reverse proxy, WAF, and passive database hints from the already-fetched main
    page response, plus a small set of read-only CMS static-file probes.
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.cms_detector = CMSDetector(client, threads=threads)
        self.framework_detector = FrameworkDetector()
        self.language_detector = LanguageDetector()
        self.server_detector = ServerDetector()
        self.waf_detector = WAFDetector()
        self.database_fingerprint = DatabaseFingerprint()

    def analyze(self, base_url: str, response, soup) -> Dict[str, Any]:
        headers = dict(response.headers)
        html = response.text
        cookie_names = list(response.cookies.keys())

        cms = self.cms_detector.analyze(base_url, headers, html, soup, cookie_names)
        frameworks = self.framework_detector.analyze(headers, html, soup, cookie_names)
        language = self.language_detector.analyze(headers, html, cookie_names)
        server = self.server_detector.analyze(headers)
        waf = self.waf_detector.analyze(headers, cookie_names)
        database = self.database_fingerprint.analyze(
            html, cms.get("detected"), frameworks.get("backend", {}).get("detected")
        )

        sub_reports = [cms, frameworks, language, server, waf, database]
        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        return {
            "cms": cms,
            "frameworks": frameworks,
            "language": language,
            "server": server,
            "waf": waf,
            "database": database,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
