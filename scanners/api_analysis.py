from __future__ import annotations

from typing import Any, Dict, List

from analyzers.api_discovery import APIDiscovery
from analyzers.auth_detector import AuthDetector
from analyzers.graphql_analyzer import GraphQLAnalyzer
from analyzers.json_schema_analyzer import JSONSchemaAnalyzer
from analyzers.rate_limit_analyzer import RateLimitAnalyzer
from analyzers.rest_analyzer import RESTAnalyzer
from analyzers.swagger_analyzer import SwaggerAnalyzer

_EMPTY_SUB_REPORT: Dict[str, Any] = {
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}

# Fully-shaped placeholder used when modules.api_discovery is disabled - see the matching
# comment in scanners/web_analysis.py for why bare {} placeholders are unsafe for Jinja's
# chained attribute access in the HTML report template.
EMPTY_API_ANALYSIS_REPORT: Dict[str, Any] = {
    "discovery": {"endpoints": [], "accessible_count": 0, **_EMPTY_SUB_REPORT},
    "swagger": {
        "found": False,
        "url": None,
        "api_name": None,
        "api_version": None,
        "endpoint_count": 0,
        "authentication": [],
        **_EMPTY_SUB_REPORT,
    },
    "graphql": {"endpoints": [], "detected": False, **_EMPTY_SUB_REPORT},
    "rest": {"endpoints": [], **_EMPTY_SUB_REPORT},
    "authentication": {"mechanisms": [], "protected_endpoint_count": 0, **_EMPTY_SUB_REPORT},
    "rate_limit": {"endpoints": [], "rate_limit_headers_present": False, **_EMPTY_SUB_REPORT},
    "json_schema": {"schemas": [], **_EMPTY_SUB_REPORT},
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class ApiAnalysisEngine:
    """Orchestrates the Ders 17 "API Discovery & Security Analyzer" sub-analyzers into one report.

    Probes common REST/GraphQL/OpenAPI paths, parses any exposed Swagger/OpenAPI spec, checks
    GraphQL introspection, infers supported HTTP methods and the authentication mechanism, and
    reads rate-limit headers + JSON response shape off whatever was discovered.
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.api_discovery = APIDiscovery(client, threads=threads)
        self.swagger_analyzer = SwaggerAnalyzer(client)
        self.graphql_analyzer = GraphQLAnalyzer(client)
        self.rest_analyzer = RESTAnalyzer(client)
        self.auth_detector = AuthDetector()
        self.rate_limit_analyzer = RateLimitAnalyzer()
        self.json_schema_analyzer = JSONSchemaAnalyzer()

    def analyze(self, base_url: str) -> Dict[str, Any]:
        discovery = self.api_discovery.analyze(base_url)
        endpoints = discovery["endpoints"]
        accessible = [endpoint for endpoint in endpoints if endpoint["accessible"]]

        swagger = self.swagger_analyzer.analyze(base_url)
        graphql = self.graphql_analyzer.analyze(base_url)
        rest = self.rest_analyzer.analyze(accessible)
        authentication = self.auth_detector.analyze(endpoints)
        rate_limit = self.rate_limit_analyzer.analyze(endpoints)
        json_schema = self.json_schema_analyzer.analyze(endpoints)

        sub_reports = [discovery, swagger, graphql, rest, authentication, rate_limit, json_schema]

        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        return {
            "discovery": discovery,
            "swagger": swagger,
            "graphql": graphql,
            "rest": rest,
            "authentication": authentication,
            "rate_limit": rate_limit,
            "json_schema": json_schema,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
