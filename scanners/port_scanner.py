import concurrent.futures
import socket
import urllib.parse
from typing import Any, Dict, Iterable, List, Optional

from core.constants import DEFAULT_THREADS
from scanners.banner_grabber import BannerGrabber
from scanners.service_detector import ServiceDetector


class PortScanner:
    DEFAULT_PORT_RANGE = range(1, 1001)

    def __init__(self, threads: int = DEFAULT_THREADS, timeout: float = 1.0) -> None:
        self.threads = threads
        self.timeout = timeout
        self.banner_grabber = BannerGrabber(timeout=timeout)
        self.service_detector = ServiceDetector()

    def scan(
        self,
        target: str,
        ports: Optional[List[int]] = None,
        port_range: Optional[str] = None,
    ) -> Dict[str, Any]:
        host = self._normalize_target(target)
        scan_ports = self._resolve_port_list(ports, port_range)
        port_results: List[Dict[str, Any]] = []

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self._scan_port, host, port): port for port in scan_ports
            }
            for future in concurrent.futures.as_completed(futures):
                port_results.append(future.result())

        port_results.sort(key=lambda item: item["port"])
        service_findings = [entry["service_info"] for entry in port_results if entry["status"] == "OPEN"]
        service_risk = self._aggregate_service_risk(service_findings)

        return {
            "ports": port_results,
            "service_findings": service_findings,
            "total_risk_score": service_risk,
            "recommendations": [],
            "service_payload": {
                "service_findings": service_findings,
                "total_risk_score": service_risk,
                "recommendations": [],
            },
        }

    def _normalize_target(self, target: str) -> str:
        parsed = urllib.parse.urlparse(target)
        if parsed.scheme and parsed.hostname:
            return parsed.hostname
        return target

    def _resolve_port_list(
        self,
        ports: Optional[List[int]],
        port_range: Optional[str],
    ) -> List[int]:
        if ports:
            normalized = sorted({port for port in ports if 1 <= port <= 65535})
            return normalized

        if port_range:
            try:
                start_str, end_str = port_range.split("-", 1)
                start = max(1, int(start_str))
                end = min(65535, int(end_str))
                if start <= end:
                    return list(range(start, end + 1))
            except ValueError:
                pass

        return list(self.DEFAULT_PORT_RANGE)

    def _scan_port(self, host: str, port: int) -> Dict[str, Any]:
        status = "CLOSED"
        banner: Optional[str] = None

        try:
            with socket.create_connection((host, port), timeout=self.timeout) as sock:
                status = "OPEN"
                banner = self.banner_grabber.grab_banner(host, port)
        except socket.timeout:
            status = "FILTERED"
        except ConnectionRefusedError:
            status = "CLOSED"
        except OSError:
            status = "FILTERED"

        service_info = self.service_detector.detect_service(port, banner if status == "OPEN" else None)
        return {
            "port": port,
            "status": status,
            "banner": banner,
            "service_info": service_info,
        }

    def _aggregate_service_risk(self, service_findings: List[Dict[str, Any]]) -> int:
        score = 0
        for finding in service_findings:
            if finding["risk_level"] == "High":
                score += 8
            elif finding["risk_level"] == "Medium":
                score += 4
            else:
                score += 1
        return score
