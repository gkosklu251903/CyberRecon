from __future__ import annotations

from typing import Any, Dict, List

from analyzers.backup_detector import BackupFileDetector
from analyzers.config_analyzer import ConfigFileAnalyzer
from analyzers.directory_listing_detector import DirectoryListingDetector
from analyzers.git_exposure_detector import GitExposureDetector
from analyzers.secret_scanner import SecretScanner
from analyzers.sensitive_file_detector import SensitiveFileDetector

_EMPTY_SUB_REPORT: Dict[str, Any] = {
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}

# Fully-shaped placeholder used when modules.secret_discovery is disabled — see the
# matching comment in scanners/web_analysis.py for why bare {} placeholders are unsafe
# for Jinja's chained attribute access in the HTML report template.
EMPTY_SECRET_DISCOVERY_REPORT: Dict[str, Any] = {
    "sensitive_files": {"files": [], "accessible_count": 0, **_EMPTY_SUB_REPORT},
    "backups": {"files": [], "accessible_count": 0, **_EMPTY_SUB_REPORT},
    "git_exposure": {"exposed": False, "head": {}, "config": {}, **_EMPTY_SUB_REPORT},
    "directory_listing": {"directories": [], "listed_count": 0, **_EMPTY_SUB_REPORT},
    "config_files": {"files": [], "accessible_count": 0, **_EMPTY_SUB_REPORT},
    "secrets": {"matches": [], "match_count": 0, "js_files_scanned": [], **_EMPTY_SUB_REPORT},
    "total_risk_score": 0,
    "recommendations": [],
    "decision_payload": {"findings": [], "total_risk_score": 0},
}


class SecretDiscoveryEngine:
    """Orchestrates the Ders 16 "Secret Discovery" sub-analyzers into one report.

    Probes for sensitive/backup files, checks for git exposure and directory listing,
    and scans HTML/JS content for likely secrets, env-var exposure, and debug info.
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.sensitive_file_detector = SensitiveFileDetector(client, threads=threads)
        self.backup_detector = BackupFileDetector(client, threads=threads)
        self.git_exposure_detector = GitExposureDetector(client)
        self.directory_listing_detector = DirectoryListingDetector(client, threads=threads)
        self.config_analyzer = ConfigFileAnalyzer()
        self.secret_scanner = SecretScanner(client)

    def analyze(self, soup, base_url: str, html_text: str) -> Dict[str, Any]:
        sensitive_files = self.sensitive_file_detector.analyze(base_url)
        backups = self.backup_detector.analyze(base_url)
        git_exposure = self.git_exposure_detector.analyze(base_url)
        directory_listing = self.directory_listing_detector.analyze(base_url)
        config_files = self.config_analyzer.analyze(sensitive_files, backups)
        secrets = self.secret_scanner.analyze(soup, base_url, html_text)

        sub_reports = [sensitive_files, backups, git_exposure, directory_listing, config_files, secrets]

        findings: List[Dict[str, Any]] = []
        recommendations: List[str] = []
        total_risk_score = 0
        for report in sub_reports:
            total_risk_score += report.get("total_risk_score", 0)
            findings.extend(report.get("decision_payload", {}).get("findings", []))
            recommendations.extend(report.get("recommendations", []))

        return {
            "sensitive_files": sensitive_files,
            "backups": backups,
            "git_exposure": git_exposure,
            "directory_listing": directory_listing,
            "config_files": config_files,
            "secrets": secrets,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(recommendations)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
