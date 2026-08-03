from typing import Any, Callable, Dict, Optional

import core.logger as core_logger
from analyzers.headers_analyzer import HeadersAnalyzer
from analyzers.tech_detector import TechDetector
from core.analyzer_manager import AnalyzerManager
from core.attack_surface_graph import AttackSurfaceGraph
from core.config_loader import AppConfig, load_config
from core.context import build_context
from core.ctf.flag_classifier import FlagClassifier
from core.ctf.flag_detector import FlagDetector
from core.decision_engine import RuleBasedDecisionEngine
from core.event_bus import EventBus
from core.graph_engine import GraphEngine
from core.logger import warning as log_warning
from core.passive_recon.pipeline import PassiveReconPipeline
from core.passive_recon.scope_manager import ScopeConfig
from core.pipeline import build_pipeline
from core.relationship_engine import RelationshipEngine
from core.secrets.secret_engine import SecretIntelligenceEngine
from core.threat_intel_engine import ThreatIntelEngine
from decision_engine.engine import DecisionEngine
from events.scan_events import AFTER_ANALYZER, AFTER_SCAN, BEFORE_ANALYZER, BEFORE_SCAN, SECRET_FOUND
from models.scan_result import ScanResult
from plugins.context import PluginContext
from plugins.manager import PluginManager
from scanners.api_analysis import ApiAnalysisEngine
from scanners.auth_session_analysis import AuthSessionEngine
from scanners.content_discovery import ContentDiscovery
from scanners.http_client import HTTPClient
from scanners.network_discovery import NetworkDiscovery
from scanners.port_scanner import PortScanner
from scanners.secret_discovery import SecretDiscoveryEngine
from scanners.tech_fingerprint import TechFingerprintEngine
from scanners.web_analysis import WebAnalysisEngine
from visualization.graph_renderer import GraphRenderer


class Scanner:
    def __init__(
        self,
        config: Optional[AppConfig] = None,
        plugin_manager: Optional[PluginManager] = None,
    ) -> None:
        self.config = config or load_config()

        self.client = HTTPClient(
            timeout=self.config.scanner.timeout,
            user_agent=self.config.scanner.user_agent,
            retries=self.config.scanner.retries,
        )
        self.headers_analyzer = HeadersAnalyzer()
        self.tech_detector = TechDetector()
        self.network_discovery = NetworkDiscovery()
        self.content_discovery = ContentDiscovery(
            client=self.client,
            threads=self.config.scanner.threads,
            wordlist_path=self.config.scanner.wordlist,
        )
        self.port_scanner = PortScanner(threads=self.config.scanner.threads)
        self.web_analysis_engine = WebAnalysisEngine(self.client, threads=self.config.scanner.threads)
        self.secret_discovery_engine = SecretDiscoveryEngine(self.client, threads=self.config.scanner.threads)
        self.secret_intelligence_engine = SecretIntelligenceEngine()
        self.flag_detector_engine = FlagDetector()
        self.flag_classifier_engine = FlagClassifier()
        self.api_analysis_engine = ApiAnalysisEngine(self.client, threads=self.config.scanner.threads)
        self.tech_fingerprint_engine = TechFingerprintEngine(self.client, threads=self.config.scanner.threads)
        self.auth_session_engine = AuthSessionEngine(self.client, threads=self.config.scanner.threads)
        self.decision_engine = DecisionEngine()
        self.rule_based_decision_engine = RuleBasedDecisionEngine()
        self.relationship_engine = RelationshipEngine()
        self.threat_intel_engine = ThreatIntelEngine()
        self.passive_recon_pipeline = PassiveReconPipeline()
        self.passive_recon_scope_config = ScopeConfig(
            allowed_domains=list(self.config.passive_recon.scope.allowed_domains),
            allow_subdomains=self.config.passive_recon.scope.allow_subdomains,
        )
        self.graph_engine = GraphEngine()
        self.attack_surface_graph = AttackSurfaceGraph()
        self.graph_renderer = GraphRenderer()
        self.analyzer_manager = AnalyzerManager()

        self.plugin_manager: Optional[PluginManager] = plugin_manager
        if self.plugin_manager is None and self.config.plugins.enabled:
            self.plugin_manager = PluginManager()
            self.plugin_manager.load_plugins()

        self.event_bus = EventBus()
        self.event_bus.subscribe(
            SECRET_FOUND,
            lambda event: log_warning(
                f"Secret discovery flagged findings for stage '{event.payload.get('stage')}'"
            ),
        )
        if self.plugin_manager is not None:
            self.event_bus.subscribe(
                BEFORE_SCAN, lambda event: self.plugin_manager.run_hook("on_before_scan", event.payload)
            )
            self.event_bus.subscribe(
                AFTER_SCAN, lambda event: self.plugin_manager.run_hook("on_after_scan", event.payload)
            )
            self.event_bus.subscribe(
                BEFORE_ANALYZER,
                lambda event: self.plugin_manager.run_hook("on_before_analyzer", event.payload),
            )
            self.event_bus.subscribe(
                AFTER_ANALYZER,
                lambda event: self.plugin_manager.run_hook("on_after_analyzer", event.payload),
            )

    def scan(
        self,
        target: str,
        ports: None | list[int] = None,
        port_range: None | str = None,
        progress_callback: Optional[Callable[[str], None]] = None,
        scan_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        def _report_progress(stage: str) -> None:
            if progress_callback is not None:
                progress_callback(stage)

        self.event_bus.publish(BEFORE_SCAN, {"target": target})

        _report_progress("fetching")
        context = build_context(target, self.client)

        steps = build_pipeline(self, self.config, ports=ports, port_range=port_range)
        self.analyzer_manager.run(context, steps, self.event_bus, progress_callback)

        _report_progress("plugins")
        plugin_results = self._run_plugins(
            target, context.http, ports, context.reports.get("scoring", {}), context.reports, scan_id
        )

        result = ScanResult.from_context(target, context, plugin_results)

        _report_progress("done")
        self.event_bus.publish(AFTER_SCAN, {"target": target})
        return result.to_dict()

    def _run_plugins(self, target, response, ports, decision_report, shared_results, scan_id):
        if self.plugin_manager is None:
            return [{"name": "Plugins", "status": "disabled", "output": "Plugin system disabled in config"}]

        plugin_context = PluginContext(
            target=target,
            config=self.plugin_manager.config,
            scan_id=scan_id,
            metadata={"module": "scanners.scanner"},
            shared_results=shared_results,
            logger=core_logger,
            http=response,
            headers=dict(response.headers),
            ports=ports or [],
            findings=decision_report.get("recommendations", []),
        )
        return self.plugin_manager.run_plugins(plugin_context)


def main() -> None:
    scanner = Scanner()
    result = scanner.scan("https://example.com")
    print(result)


if __name__ == "__main__":
    main()
