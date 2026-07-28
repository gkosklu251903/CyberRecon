from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import yaml

from risk.scoring import Scoring

# yaml.safe_load happily parses JSON too (JSON is a YAML subset), so one loader covers
# both swagger.json/openapi.json and swagger.yaml/openapi.yaml candidates.
SWAGGER_PATHS = [
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/api/swagger.json",
    "/api/openapi.json",
    "/v1/swagger.json",
    "/v2/swagger.json",
]

MAX_BODY_CHARS = 500_000

_EMPTY_REPORT: Dict[str, Any] = {
    "found": False,
    "url": None,
    "api_name": None,
    "api_version": None,
    "endpoint_count": 0,
    "authentication": [],
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class SwaggerAnalyzer:
    """Detects and parses exposed Swagger/OpenAPI specification files."""

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, base_url: str) -> Dict[str, Any]:
        spec = None
        source_url = None
        for path in SWAGGER_PATHS:
            url = urljoin(base_url, path)
            try:
                response, _ = self.client.get(url)
            except Exception:
                continue
            if response.status_code != 200:
                continue
            parsed = self._parse(response.text[:MAX_BODY_CHARS])
            if parsed is not None:
                spec = parsed
                source_url = url
                break

        if spec is None:
            return dict(_EMPTY_REPORT)

        info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
        paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
        auth_methods = self._extract_auth(spec)

        finding = {
            "type": "public_swagger_exposed",
            "title": "Public Swagger/OpenAPI specification exposed",
            "description": f"{source_url} exposes a machine-readable API specification listing "
            f"{len(paths)} endpoint(s).",
            "severity": "Medium",
            "risk_score": Scoring.severity_to_score("Medium"),
            "recommendation": "Restrict access to the API specification or ensure it does not "
            "reveal internal-only endpoints.",
            "category": "API",
            "confidence": 90,
            "metadata": {"url": source_url, "endpoint_count": len(paths)},
        }
        total_risk_score = finding["risk_score"]

        return {
            "found": True,
            "url": source_url,
            "api_name": info.get("title"),
            "api_version": info.get("version"),
            "endpoint_count": len(paths),
            "authentication": auth_methods,
            "total_risk_score": total_risk_score,
            "recommendations": [finding["recommendation"]],
            "decision_payload": {"findings": [finding], "total_risk_score": total_risk_score},
        }

    def _parse(self, text: str) -> Optional[Dict[str, Any]]:
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
        if not isinstance(data, dict):
            return None
        if "swagger" not in data and "openapi" not in data:
            return None
        return data

    def _extract_auth(self, spec: Dict[str, Any]) -> List[str]:
        methods: List[str] = []
        security_definitions = spec.get("securityDefinitions") or {}
        components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
        security_schemes = (components or {}).get("securitySchemes") or {}
        for definitions in (security_definitions, security_schemes):
            if not isinstance(definitions, dict):
                continue
            for scheme in definitions.values():
                if not isinstance(scheme, dict):
                    continue
                scheme_type = scheme.get("type", "unknown")
                scheme_name = scheme.get("scheme") or scheme.get("name") or scheme_type
                methods.append(f"{scheme_type}:{scheme_name}")
        return sorted(set(methods))
