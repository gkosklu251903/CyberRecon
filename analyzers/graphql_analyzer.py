from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from risk.scoring import Scoring

GRAPHQL_PATHS = ["/graphql", "/api/graphql"]

# Minimal, read-only introspection probe: just enough to prove introspection is enabled
# without pulling the full schema.
INTROSPECTION_QUERY = {"query": "{__schema{queryType{name}}}"}


class GraphQLAnalyzer:
    """Detects GraphQL endpoints and checks whether introspection is enabled."""

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, base_url: str) -> Dict[str, Any]:
        endpoints: List[Dict[str, Any]] = []
        for path in GRAPHQL_PATHS:
            url = urljoin(base_url, path)
            result = self._probe(url, path)
            if result is not None:
                endpoints.append(result)

        findings: List[Dict[str, Any]] = []
        for endpoint in endpoints:
            if endpoint["introspection_enabled"]:
                findings.append(
                    self._finding(
                        "graphql_introspection_enabled",
                        f"GraphQL introspection enabled at {endpoint['path']}",
                        f"{endpoint['url']} answers introspection queries, revealing the full schema "
                        "(types, queries, mutations) to any caller.",
                        "Medium",
                        f"Disable introspection on {endpoint['path']} in production or require authentication.",
                    )
                )
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "endpoints": endpoints,
            "detected": any(e["detected"] for e in endpoints),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, url: str, path: str) -> Optional[Dict[str, Any]]:
        result: Dict[str, Any] = {
            "path": path,
            "url": url,
            "detected": False,
            "http_method": "POST",
            "status_code": None,
            "content_type": None,
            "introspection_enabled": False,
        }
        try:
            response, _ = self.client.post(url, json=INTROSPECTION_QUERY)
        except Exception:
            return None

        result["status_code"] = response.status_code
        result["content_type"] = response.headers.get("Content-Type")
        if response.status_code == 404:
            return None

        result["detected"] = True
        try:
            payload = response.json()
        except ValueError:
            payload = None
        if isinstance(payload, dict) and isinstance(payload.get("data"), dict):
            schema = payload["data"].get("__schema")
            if isinstance(schema, dict):
                result["introspection_enabled"] = True
        return result

    def _finding(
        self, finding_type: str, title: str, description: str, severity: str, recommendation: str
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "API",
            "confidence": 90,
            "metadata": {},
        }
