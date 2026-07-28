from __future__ import annotations

from typing import Any, Dict, List

from analyzers.backend_detector import BackendDetector
from analyzers.frontend_detector import FrontendDetector


class FrameworkDetector:
    """Combines BackendDetector + FrontendDetector into one "frameworks" view.

    Item 2 (Backend Framework Detection) and item 3 (Frontend Framework Detection) share
    a single entry point here since both ultimately answer "what framework(s) is this app
    built on" from the same page fetch - callers that only care about one side can still
    reach into `backend`/`frontend` directly.
    """

    def __init__(self) -> None:
        self.backend_detector = BackendDetector()
        self.frontend_detector = FrontendDetector()

    def analyze(self, headers: Dict[str, str], html: str, soup, cookie_names: List[str]) -> Dict[str, Any]:
        backend = self.backend_detector.analyze(headers, html, cookie_names)
        frontend = self.frontend_detector.analyze(html, soup)

        sub_reports = [backend, frontend]
        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        return {
            "backend": backend,
            "frontend": frontend,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
