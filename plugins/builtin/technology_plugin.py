from __future__ import annotations

from typing import Any, Dict

from plugins.base import TechPlugin


class TechnologyInsightPlugin(TechPlugin):
    """Ders 35 item 7's builtin technology plugin - summarizes what
    analyzers/tech_detector.py and scanners/tech_fingerprint.py already identified."""

    name = "technology"
    version = "1.0.0"
    description = "Summarizes technologies already fingerprinted for this scan."
    author = "CyberRecon"

    def run(self, context: Any) -> Dict[str, Any]:
        shared_results = getattr(context, "shared_results", None) or {}
        technology_report = shared_results.get("technology", {}) or {}
        tech_fingerprint_report = shared_results.get("tech_fingerprint", {}) or {}

        technologies = [
            technology.get("name")
            for technology in technology_report.get("technologies", [])
            if technology.get("name")
        ]
        cms = (tech_fingerprint_report.get("cms") or {}).get("detected")

        return {
            "data": {
                "technologies": technologies,
                "technology_count": len(technologies),
                "cms": cms,
            },
            "findings": [],
        }
