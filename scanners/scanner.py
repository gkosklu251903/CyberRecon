from typing import Any, Dict

from analyzers.headers_analyzer import HeadersAnalyzer
from analyzers.tech_detector import TechDetector
from decision_engine.engine import DecisionEngine
from plugins.context import PluginContext
from plugins.manager import PluginManager
from scanners.content_discovery import ContentDiscovery
from scanners.http_client import HTTPClient
from scanners.network_discovery import NetworkDiscovery
from scanners.parser import HTMLParser
from scanners.port_scanner import PortScanner


class Scanner:
    def __init__(self) -> None:
        self.client = HTTPClient()
        self.headers_analyzer = HeadersAnalyzer()
        self.tech_detector = TechDetector()
        self.network_discovery = NetworkDiscovery()
        self.content_discovery = ContentDiscovery()
        self.port_scanner = PortScanner()
        self.decision_engine = DecisionEngine()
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
        content_report = self.content_discovery.discover(target, response)
        port_report = self.port_scanner.scan(target, ports=ports, port_range=port_range)
        decision_report = self.decision_engine.evaluate(
            target,
            header_report,
            technology_report,
            network_report,
            content_report,
            port_report,
        )

        plugin_context = PluginContext(
            target=target,
            http=response,
            headers=dict(response.headers),
            ports=ports or [],
            findings=decision_report.get("recommendations", []),
        )
        plugin_results = self.plugin_manager.run_plugins(plugin_context)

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
            "decision_report": decision_report,
            "plugin_results": plugin_results,
        }


def main() -> None:
    scanner = Scanner()
    result = scanner.scan("https://example.com")
    print(result)


if __name__ == "__main__":
    main()
