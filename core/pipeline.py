from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from core.config_loader import AppConfig
from core.passive_recon.pipeline import EMPTY_PASSIVE_RECON_REPORT
from core.secrets.secret_engine import EMPTY_SECRET_INTELLIGENCE_REPORT
from models.scan_context import ScanContext
from models.scan_result import EMPTY_PORT_REPORT
from models.threat_intel import EMPTY_THREAT_INTEL_REPORT
from scanners.api_analysis import EMPTY_API_ANALYSIS_REPORT
from scanners.auth_session_analysis import EMPTY_AUTH_SESSION_REPORT
from scanners.secret_discovery import EMPTY_SECRET_DISCOVERY_REPORT
from scanners.tech_fingerprint import EMPTY_TECH_FINGERPRINT_REPORT
from scanners.web_analysis import EMPTY_WEB_ANALYSIS_REPORT


def _collect_secret_evidence(ctx: ScanContext, client: Any, max_js_files: int) -> Dict[str, Any]:
    """Ders 40's Evidence collection (item 1's diagram) - the HTML the scan already
    fetched (`ctx.http.text`), same-host JavaScript files (the same "third-party CDN
    noise is less interesting" heuristic analyzers/secret_scanner.py already uses), and
    the response headers. No new network calls beyond fetching those same-host scripts,
    capped at `max_js_files`."""
    base_url = ctx.http.url
    base_host = urlparse(base_url).hostname or ""

    script_urls: List[str] = []
    for script in ctx.soup.find_all("script"):
        src = script.get("src")
        if not src:
            continue
        absolute_url = urljoin(base_url, src)
        if urlparse(absolute_url).hostname == base_host:
            script_urls.append(absolute_url)
    script_urls = list(dict.fromkeys(script_urls))[:max_js_files]

    javascript: Dict[str, str] = {}
    for url in script_urls:
        try:
            response, _ = client.get(url)
            javascript[url] = response.text
        except Exception:
            continue

    return {"html": ctx.http.text, "javascript": javascript, "headers": ctx.raw_headers}


@dataclass
class AnalyzerStep:
    """One node of the analyzer pipeline.

    `run` receives the shared ScanContext and returns the report dict to store under
    `context.reports[name]`. `empty_result` is what gets stored instead when the step is
    disabled, skipped (an unmet dependency), or raises.
    """

    name: str
    run: Callable[[ScanContext], Dict[str, Any]]
    empty_result: Dict[str, Any]
    depends_on: List[str] = field(default_factory=list)
    enabled: bool = True


def build_pipeline(
    scanner: Any,
    config: AppConfig,
    ports: Optional[List[int]] = None,
    port_range: Optional[str] = None,
) -> List[AnalyzerStep]:
    """Build the ordered analyzer steps for one scan, wired to the engine instances
    already constructed on `scanner` (Scanner.__init__). Declaration order matches the
    legacy progress-stage order; the only real dependencies are `tech_fingerprint` (needs
    the `technology` report produced by the `headers` step) and `scoring` (needs every
    other report to compute the total risk score)."""

    def _run_headers(ctx: ScanContext) -> Dict[str, Any]:
        ctx.reports["technology"] = scanner.tech_detector.analyze(ctx.raw_headers, ctx.http.text)
        return scanner.headers_analyzer.analyze(ctx.raw_headers)

    def _run_network(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.network_discovery.discover(ctx.target, ctx.http)

    def _run_content(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.content_discovery.discover(ctx.target, ctx.http)

    def _run_ports(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.port_scanner.scan(ctx.target, ports=ports, port_range=port_range)

    def _run_web_analysis(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.web_analysis_engine.analyze(ctx.soup, ctx.http.url, ctx.http)

    def _run_secret_discovery(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.secret_discovery_engine.analyze(ctx.soup, ctx.http.url, ctx.http.text)

    def _run_secret_intelligence(ctx: ScanContext) -> Dict[str, Any]:
        evidence = _collect_secret_evidence(
            ctx, scanner.client, scanner.secret_intelligence_engine.detector.max_js_files
        )
        # Stashed under a name no AnalyzerStep/ScanResult reads directly (item 6's flag
        # detection reuses this exact evidence shape) - avoids fetching the same
        # same-host JavaScript files a second time for the flag_detection stage below.
        ctx.reports["_shared_evidence_cache"] = evidence
        return scanner.secret_intelligence_engine.detect(evidence)

    def _run_flag_detection(ctx: ScanContext) -> Dict[str, Any]:
        evidence = ctx.reports.get("_shared_evidence_cache") or _collect_secret_evidence(
            ctx, scanner.client, scanner.flag_detector_engine.max_js_files
        )
        candidates = scanner.flag_detector_engine.detect(evidence)
        flags = scanner.flag_classifier_engine.build_flag_evidence(ctx.target, candidates)
        return {"flags": [flag.to_dict() for flag in flags], "total": len(flags)}

    def _run_api_discovery(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.api_analysis_engine.analyze(ctx.http.url)

    def _run_tech_fingerprint(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.tech_fingerprint_engine.analyze(ctx.http.url, ctx.http, ctx.soup)

    def _run_auth_session(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.auth_session_engine.analyze(ctx.http.url, ctx.http, ctx.soup)

    def _run_threat_intel(ctx: ScanContext) -> Dict[str, Any]:
        network_report = ctx.reports.get("network", {})
        return scanner.threat_intel_engine.analyze(
            domain=network_report.get("domain") or "",
            ip_addresses=network_report.get("ip_addresses", []),
            dns_records=network_report.get("dns_records", {}),
            headers=ctx.raw_headers,
            reverse_dns=network_report.get("reverse_dns", {}),
        )

    def _run_passive_recon(ctx: ScanContext) -> Dict[str, Any]:
        network_report = ctx.reports.get("network", {})
        threat_intel_report = ctx.reports.get("threat_intel", {})
        status_code = getattr(ctx.http, "status_code", None)
        primary_target_active = status_code is not None and status_code < 400
        return scanner.passive_recon_pipeline.run(
            target_domain=network_report.get("domain") or ctx.target,
            network_report=network_report,
            threat_intel_report=threat_intel_report,
            scope_config=scanner.passive_recon_scope_config,
            primary_target_active=primary_target_active,
        )

    def _run_decision_engine(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.rule_based_decision_engine.evaluate(ctx)

    def _run_graph(ctx: ScanContext) -> Dict[str, Any]:
        decision_engine_report = ctx.reports.get("decision_engine", {})
        graph = scanner.relationship_engine.build(ctx.target, ctx, decision_engine_report)
        attack_surface = scanner.attack_surface_graph.extract(graph)
        attack_paths = scanner.graph_engine.find_attack_paths(graph)
        return {
            "nodes": [node.to_dict() for node in graph.all_nodes()],
            "edges": [edge.to_dict() for edge in graph.all_edges()],
            "svg": scanner.graph_renderer.render_svg(attack_surface),
            "top_risk_nodes": scanner.attack_surface_graph.top_risk_nodes(graph),
            "attack_paths": [[node.name for node in path] for path in attack_paths],
        }

    def _run_scoring(ctx: ScanContext) -> Dict[str, Any]:
        return scanner.decision_engine.evaluate(
            ctx.target,
            ctx.reports.get("headers", {}),
            ctx.reports.get("technology", {}),
            ctx.reports.get("network", {}),
            ctx.reports.get("content", {}),
            ctx.reports.get("ports", dict(EMPTY_PORT_REPORT)),
            ctx.reports.get("web_analysis", dict(EMPTY_WEB_ANALYSIS_REPORT)),
            ctx.reports.get("secret_discovery", dict(EMPTY_SECRET_DISCOVERY_REPORT)),
            ctx.reports.get("api_discovery", dict(EMPTY_API_ANALYSIS_REPORT)),
            ctx.reports.get("tech_fingerprint", dict(EMPTY_TECH_FINGERPRINT_REPORT)),
            ctx.reports.get("auth_session", dict(EMPTY_AUTH_SESSION_REPORT)),
        )

    return [
        AnalyzerStep(name="headers", run=_run_headers, empty_result={}),
        AnalyzerStep(name="network", run=_run_network, empty_result={}),
        AnalyzerStep(
            name="content", run=_run_content, empty_result={}, enabled=config.modules.content
        ),
        AnalyzerStep(
            name="ports",
            run=_run_ports,
            empty_result=dict(EMPTY_PORT_REPORT),
            enabled=config.modules.ports,
        ),
        AnalyzerStep(
            name="web_analysis",
            run=_run_web_analysis,
            empty_result=dict(EMPTY_WEB_ANALYSIS_REPORT),
            enabled=config.modules.web_analysis,
        ),
        AnalyzerStep(
            name="secret_discovery",
            run=_run_secret_discovery,
            empty_result=dict(EMPTY_SECRET_DISCOVERY_REPORT),
            enabled=config.modules.secret_discovery,
        ),
        AnalyzerStep(
            name="secret_intelligence",
            run=_run_secret_intelligence,
            empty_result=dict(EMPTY_SECRET_INTELLIGENCE_REPORT),
            enabled=config.modules.secret_intelligence,
        ),
        AnalyzerStep(
            name="flag_detection",
            run=_run_flag_detection,
            empty_result={"flags": [], "total": 0},
            enabled=config.modules.secret_intelligence,
            depends_on=["secret_intelligence"],
        ),
        AnalyzerStep(
            name="api_discovery",
            run=_run_api_discovery,
            empty_result=dict(EMPTY_API_ANALYSIS_REPORT),
            enabled=config.modules.api_discovery,
        ),
        AnalyzerStep(
            name="tech_fingerprint",
            run=_run_tech_fingerprint,
            empty_result=dict(EMPTY_TECH_FINGERPRINT_REPORT),
            enabled=config.modules.tech_fingerprint,
            depends_on=["headers"],
        ),
        AnalyzerStep(
            name="auth_session",
            run=_run_auth_session,
            empty_result=dict(EMPTY_AUTH_SESSION_REPORT),
            enabled=config.modules.auth_session,
        ),
        AnalyzerStep(
            name="threat_intel",
            run=_run_threat_intel,
            empty_result=dict(EMPTY_THREAT_INTEL_REPORT),
            enabled=config.modules.threat_intel,
            depends_on=["network"],
        ),
        AnalyzerStep(
            name="passive_recon",
            run=_run_passive_recon,
            empty_result=dict(EMPTY_PASSIVE_RECON_REPORT),
            enabled=config.passive_recon.enabled,
            depends_on=["threat_intel"],
        ),
        AnalyzerStep(
            name="scoring",
            run=_run_scoring,
            empty_result={},
            depends_on=[
                "headers",
                "network",
                "content",
                "ports",
                "web_analysis",
                "secret_discovery",
                "api_discovery",
                "tech_fingerprint",
                "auth_session",
            ],
        ),
        AnalyzerStep(
            name="decision_engine",
            run=_run_decision_engine,
            empty_result={
                "overall_score": 0,
                "overall_risk": "Unknown",
                "security_score": 0,
                "attack_surface_score": 0,
                "exposure_score": 0,
                "correlation_matches": [],
                "priority_findings": [],
                "finding_groups": {},
                "recommendations": [],
                "recommendation_groups": {},
                "confidence": {},
                "mitre_mappings": [],
                "mitre_tactic_summary": {},
                "owasp_mappings": [],
                "owasp_category_summary": {},
                "owasp_coverage": {"categories_found": 0, "total_categories": 10},
                "intelligence": [],
                "summary": {
                    "overall_risk": "Unknown",
                    "attack_surface_score": 0,
                    "security_score": 0,
                    "exposure_score": 0,
                    "recommendations_count": 0,
                },
            },
            depends_on=["scoring", "threat_intel", "passive_recon"],
        ),
        AnalyzerStep(
            name="graph",
            run=_run_graph,
            empty_result={
                "nodes": [],
                "edges": [],
                "svg": "",
                "top_risk_nodes": [],
                "attack_paths": [],
            },
            depends_on=["decision_engine", "threat_intel", "passive_recon"],
        ),
    ]
