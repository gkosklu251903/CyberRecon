from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List
from urllib.parse import urljoin

from risk.scoring import Scoring

API_PATHS = [
    "/api",
    "/api/v1",
    "/api/v2",
    "/rest",
    "/graphql",
    "/swagger",
    "/swagger-ui",
    "/openapi.json",
    "/openapi.yaml",
    "/docs",
    "/redoc",
]

DEBUG_API_PATHS = [
    "/api/debug",
    "/api/test",
    "/api/internal",
    "/debug",
    "/_debug",
]

DOCUMENTATION_PATHS = {"/swagger", "/swagger-ui", "/openapi.json", "/openapi.yaml", "/docs", "/redoc"}

# Response bodies are kept for downstream analyzers (json_schema) but capped so a huge
# API response can't blow up memory during a scan.
MAX_BODY_CHARS = 20000


class APIDiscovery:
    """Probes a fixed set of common REST/GraphQL/OpenAPI paths and records what's exposed."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, base_url: str) -> Dict[str, Any]:
        candidates = sorted(set(API_PATHS + DEBUG_API_PATHS))
        endpoints: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, base_url, path): path for path in candidates}
            for future in concurrent.futures.as_completed(futures):
                endpoints.append(future.result())
        endpoints.sort(key=lambda item: item["path"])

        accessible = [item for item in endpoints if item["accessible"]]
        findings = self._build_findings(accessible)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "endpoints": endpoints,
            "accessible_count": len(accessible),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, base_url: str, path: str) -> Dict[str, Any]:
        url = urljoin(base_url, path)
        result: Dict[str, Any] = {
            "path": path,
            "url": url,
            "status_code": None,
            "content_type": None,
            "headers": {},
            "elapsed": None,
            "is_json": False,
            "body": None,
            "accessible": False,
        }
        try:
            response, elapsed = self.client.get(url)
        except Exception:
            return result

        content_type = response.headers.get("Content-Type", "")
        result.update(
            {
                "status_code": response.status_code,
                "content_type": content_type,
                "headers": dict(response.headers),
                "elapsed": round(elapsed, 3),
                "is_json": "json" in content_type.lower(),
                "accessible": response.status_code == 200,
            }
        )
        if result["accessible"] and (result["is_json"] or path in DOCUMENTATION_PATHS):
            result["body"] = response.text[:MAX_BODY_CHARS]
        return result

    def _build_findings(self, accessible: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for item in accessible:
            if item["path"] in DEBUG_API_PATHS:
                findings.append(
                    self._finding(
                        "debug_api_endpoint",
                        f"Debug/internal API endpoint accessible: {item['path']}",
                        f"{item['url']} returned HTTP {item['status_code']}, suggesting a debug or "
                        "internal-only endpoint is reachable from outside.",
                        "High",
                        f"Remove or restrict access to {item['path']} in production.",
                    )
                )
            elif item["path"] in DOCUMENTATION_PATHS:
                findings.append(
                    self._finding(
                        "exposed_api_documentation",
                        f"Publicly accessible API documentation: {item['path']}",
                        f"{item['url']} returned HTTP {item['status_code']}, exposing API documentation "
                        "or a Swagger/OpenAPI UI to anyone.",
                        "Medium",
                        f"Restrict access to {item['path']} or require authentication to view API documentation.",
                    )
                )
        return findings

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
            "confidence": 85,
            "metadata": {},
        }
