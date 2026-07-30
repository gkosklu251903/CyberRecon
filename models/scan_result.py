from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

from models.scan_context import ScanContext

EMPTY_PORT_REPORT = {
    "ports": [],
    "service_findings": [],
    "total_risk_score": 0,
    "recommendations": [],
    "service_payload": {"service_findings": [], "total_risk_score": 0, "recommendations": []},
}


@dataclass
class ScanResult:
    """Unified result of a single-target scan.

    `to_dict()` reproduces the exact dict shape `Scanner.scan()` returned before the
    pipeline refactor (same keys), plus additive fields (`performance_metrics`,
    `scan_timeline`, `errors`) that existing consumers simply never read.
    """

    target: str
    url: str
    status: int
    time: float
    server: str
    content_type: str
    title: str
    language: str
    page_size: int
    headers_report: Dict[str, Any]
    technology_report: Dict[str, Any]
    network_report: Dict[str, Any]
    content_report: Dict[str, Any]
    port_report: Dict[str, Any]
    web_analysis_report: Dict[str, Any]
    secret_discovery_report: Dict[str, Any]
    api_report: Dict[str, Any]
    tech_fingerprint_report: Dict[str, Any]
    auth_session_report: Dict[str, Any]
    decision_report: Dict[str, Any]
    plugin_results: List[Dict[str, Any]]
    decision_engine_report: Dict[str, Any] = field(default_factory=dict)
    graph_report: Dict[str, Any] = field(default_factory=dict)
    threat_intel_report: Dict[str, Any] = field(default_factory=dict)
    passive_recon_report: Dict[str, Any] = field(default_factory=dict)
    secret_intelligence_report: Dict[str, Any] = field(default_factory=dict)
    flag_detection_report: Dict[str, Any] = field(default_factory=dict)
    performance_metrics: Dict[str, float] = field(default_factory=dict)
    scan_timeline: List[Dict[str, Any]] = field(default_factory=list)
    errors: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_context(
        cls,
        target: str,
        context: ScanContext,
        plugin_results: List[Dict[str, Any]],
    ) -> "ScanResult":
        response = context.http
        reports = context.reports
        return cls(
            target=target,
            url=response.url,
            status=response.status_code,
            time=round(context.elapsed, 3),
            server=response.headers.get("Server", "Unknown"),
            content_type=response.headers.get("Content-Type", "Unknown"),
            title=context.parser.title(),
            language=context.parser.language(),
            page_size=len(response.content),
            headers_report=reports.get("headers", {}),
            technology_report=reports.get("technology", {}),
            network_report=reports.get("network", {}),
            content_report=reports.get("content", {}),
            port_report=reports.get("ports", dict(EMPTY_PORT_REPORT)),
            web_analysis_report=reports.get("web_analysis", {}),
            secret_discovery_report=reports.get("secret_discovery", {}),
            api_report=reports.get("api_discovery", {}),
            tech_fingerprint_report=reports.get("tech_fingerprint", {}),
            auth_session_report=reports.get("auth_session", {}),
            decision_report=reports.get("scoring", {}),
            plugin_results=plugin_results,
            decision_engine_report=reports.get("decision_engine", {}),
            graph_report=reports.get("graph", {}),
            threat_intel_report=reports.get("threat_intel", {}),
            passive_recon_report=reports.get("passive_recon", {}),
            secret_intelligence_report=reports.get("secret_intelligence", {}),
            flag_detection_report=reports.get("flag_detection", {}),
            performance_metrics=dict(context.metrics),
            scan_timeline=list(context.timeline),
            errors=dict(context.errors),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "url": self.url,
            "status": self.status,
            "time": self.time,
            "server": self.server,
            "content_type": self.content_type,
            "title": self.title,
            "language": self.language,
            "page_size": self.page_size,
            "headers_report": self.headers_report,
            "technology_report": self.technology_report,
            "network_report": self.network_report,
            "content_report": self.content_report,
            "port_report": self.port_report,
            "web_analysis_report": self.web_analysis_report,
            "secret_discovery_report": self.secret_discovery_report,
            "api_report": self.api_report,
            "tech_fingerprint_report": self.tech_fingerprint_report,
            "auth_session_report": self.auth_session_report,
            "decision_report": self.decision_report,
            "plugin_results": self.plugin_results,
            "decision_engine": self.decision_engine_report,
            "graph": self.graph_report,
            "threat_intel": self.threat_intel_report,
            "passive_recon": self.passive_recon_report,
            "secret_intelligence": self.secret_intelligence_report,
            "flag_detection": self.flag_detection_report,
            "performance_metrics": self.performance_metrics,
            "scan_timeline": self.scan_timeline,
            "errors": self.errors,
        }
