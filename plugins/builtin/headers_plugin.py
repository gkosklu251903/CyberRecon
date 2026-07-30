from __future__ import annotations

from typing import Any, Dict

from plugins.base import HTTPPlugin


class HeadersInsightPlugin(HTTPPlugin):
    """Ders 35 item 7's builtin headers plugin - summarizes what
    analyzers/headers_analyzer.py already scored, without re-scoring the same headers
    (that would double-count risk once this flows into Ders 31's risk engine)."""

    name = "headers"
    version = "1.0.0"
    description = "Summarizes the security header scan already performed for this target."
    author = "CyberRecon"
    category = "http"

    def run(self, context: Any) -> Dict[str, Any]:
        headers_report = (getattr(context, "shared_results", None) or {}).get("headers", {}) or {}

        return {
            "data": {
                "missing_headers": headers_report.get("missing", []),
                "total_risk_score": headers_report.get("total_risk_score", 0),
                "risk_level": headers_report.get("risk_level"),
            },
            "findings": [],
        }
