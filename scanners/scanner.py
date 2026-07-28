from typing import Any, Dict, Optional

from analyzers.headers_analyzer import HeadersAnalyzer
from analyzers.tech_detector import TechDetector
from core.config_loader import AppConfig, load_config
from decision_engine.engine import DecisionEngine
from plugins.context import PluginContext
from plugins.manager import PluginManager
from scanners.api_analysis import EMPTY_API_ANALYSIS_REPORT, ApiAnalysisEngine
from scanners.auth_session_analysis import EMPTY_AUTH_SESSION_REPORT, AuthSessionEngine
from scanners.content_discovery import ContentDiscovery
from scanners.http_client import HTTPClient
from scanners.network_discovery import NetworkDiscovery
from scanners.parser import HTMLParser
from scanners.port_scanner import PortScanner
from scanners.secret_discovery import EMPTY_SECRET_DISCOVERY_REPORT, SecretDiscoveryEngine
from scanners.tech_fingerprint import EMPTY_TECH_FINGERPRINT_REPORT, TechFingerprintEngine
from scanners.web_analysis import EMPTY_WEB_ANALYSIS_REPORT, WebAnalysisEngine

EMPTY_PORT_REPORT = {
    "ports": [],
    "service_findings": [],
    "total_risk_score": 0,
    "recommendations": [],
    "service_payload": {"service_findings": [], "total_risk_score": 0, "recommendations": []},
}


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
        self.api_analysis_engine = ApiAnalysisEngine(self.client, threads=self.config.scanner.threads)
        self.tech_fingerprint_engine = TechFingerprintEngine(self.client, threads=self.config.scanner.threads)
        self.auth_session_engine = AuthSessionEngine(self.client, threads=self.config.scanner.threads)
        self.decision_engine = DecisionEngine()

        self.plugin_manager: Optional[PluginManager] = plugin_manager
        if self.plugin_manager is None and self.config.plugins.enabled:
            self.plugin_manager = PluginManager()
            self.plugin_manager.load_plugins()

    def scan(
        self, target: str, ports: None | list[int] = None, port_range: None | str = None
    ) -> Dict[str, Any]:
        response, elapsed = self.client.get(target)
        parser = HTMLParser(response.text)
        raw_headers = dict(response.headers)
        header_report = self.headers_analyzer.analyze(raw_headers)
        technology_report = self.tech_detector.analyze(raw_headers, response.text)
        network_report = self.network_discovery.discover(target, response)

        content_report = (
            self.content_discovery.discover(target, response) if self.config.modules.content else {}
        )
        port_report = (
            self.port_scanner.scan(target, ports=ports, port_range=port_range)
            if self.config.modules.ports
            else dict(EMPTY_PORT_REPORT)
        )
        web_analysis_report = (
            self.web_analysis_engine.analyze(parser.soup, response.url, response)
            if self.config.modules.web_analysis
            else dict(EMPTY_WEB_ANALYSIS_REPORT)
        )
        secret_discovery_report = (
            self.secret_discovery_engine.analyze(parser.soup, response.url, response.text)
            if self.config.modules.secret_discovery
            else dict(EMPTY_SECRET_DISCOVERY_REPORT)
        )
        api_report = (
            self.api_analysis_engine.analyze(response.url)
            if self.config.modules.api_discovery
            else dict(EMPTY_API_ANALYSIS_REPORT)
        )
        tech_fingerprint_report = (
            self.tech_fingerprint_engine.analyze(response.url, response, parser.soup)
            if self.config.modules.tech_fingerprint
            else dict(EMPTY_TECH_FINGERPRINT_REPORT)
        )
        auth_session_report = (
            self.auth_session_engine.analyze(response.url, response, parser.soup)
            if self.config.modules.auth_session
            else dict(EMPTY_AUTH_SESSION_REPORT)
        )

        decision_report = self.decision_engine.evaluate(
            target,
            header_report,
            technology_report,
            network_report,
            content_report,
            port_report,
            web_analysis_report,
            secret_discovery_report,
            api_report,
            tech_fingerprint_report,
            auth_session_report,
        )

        plugin_results = self._run_plugins(target, response, ports, decision_report)

        return {
            "target": target,
            "url": response.url,
            "status": response.status_code,
            "time": round(elapsed, 3),
            "server": response.headers.get("Server", "Unknown"),
            "content_type": response.headers.get("Content-Type", "Unknown"),
            "title": parser.title(),
            "language": parser.language(),
            "page_size": len(response.content),
            "headers_report": header_report,
            "technology_report": technology_report,
            "network_report": network_report,
            "content_report": content_report,
            "port_report": port_report,
            "web_analysis_report": web_analysis_report,
            "secret_discovery_report": secret_discovery_report,
            "api_report": api_report,
            "tech_fingerprint_report": tech_fingerprint_report,
            "auth_session_report": auth_session_report,
            "decision_report": decision_report,
            "plugin_results": plugin_results,
        }

    def _run_plugins(self, target, response, ports, decision_report):
        if self.plugin_manager is None:
            return [{"name": "Plugins", "status": "disabled", "output": "Plugin system disabled in config"}]

        plugin_context = PluginContext(
            target=target,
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
