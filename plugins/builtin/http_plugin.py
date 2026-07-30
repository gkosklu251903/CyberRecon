from __future__ import annotations

from typing import Any, Dict

from plugins.base import HTTPPlugin


class HttpInsightPlugin(HTTPPlugin):
    """Ders 35 item 7's builtin HTTP plugin - summarizes the primary HTTP response
    already fetched for this scan, the same data plugins/examples/sample_plugin.py reads."""

    name = "http"
    version = "1.0.0"
    description = "Summarizes the primary HTTP response already fetched for this scan."
    author = "CyberRecon"

    def run(self, context: Any) -> Dict[str, Any]:
        http = getattr(context, "http", None)
        headers = getattr(context, "headers", {}) or {}

        return {
            "data": {
                "status_code": getattr(http, "status_code", None),
                "server": headers.get("server") or headers.get("Server"),
                "header_count": len(headers),
            },
            "findings": [],
        }
