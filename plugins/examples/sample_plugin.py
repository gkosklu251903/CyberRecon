from __future__ import annotations

from plugins.base import Plugin


class ServerHeaderAnalyzerPlugin(Plugin):
    name = "Server Header Analyzer"
    version = "1.0"

    def run(self, context):
        server = (context.headers or {}).get("server") or (context.headers or {}).get("Server")
        if not server:
            return "No server header found"
        return f"Apache Analyzer: detected server header '{server}'"
