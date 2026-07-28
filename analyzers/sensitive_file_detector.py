from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List
from urllib.parse import urljoin

from risk.scoring import Scoring

CRITICAL_FILES = {
    ".env",
    ".env.local",
    ".env.production",
    ".env.dev",
    "credentials.json",
    "secrets.yml",
    "secrets.json",
    "id_rsa",
    ".htpasswd",
    "database.sql",
    "db.sql",
    "dump.sql",
    "backup.sql",
}

HIGH_FILES = {
    "config.php.bak",
    "config.bak",
    "config.old",
    "config.orig",
    "wp-config.php.bak",
    ".npmrc",
    ".dockercfg",
    "composer.json.bak",
}

CANDIDATES = sorted(
    CRITICAL_FILES
    | HIGH_FILES
    | {
        ".env.example",
        ".gitignore",
    }
)


class SensitiveFileDetector:
    """Probes for known sensitive configuration/data files left accessible on the server."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, base_url: str) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, base_url, path): path for path in CANDIDATES}
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: item["path"])
        accessible = [item for item in results if item["accessible"]]

        findings: List[Dict[str, Any]] = []
        for item in accessible:
            severity = "Critical" if item["path"] in CRITICAL_FILES else "High"
            findings.append(
                {
                    "type": "sensitive_file_exposed",
                    "title": f"Sensitive file accessible: {item['path']}",
                    "description": f"{item['url']} returned HTTP {item['status_code']}.",
                    "severity": severity,
                    "risk_score": Scoring.severity_to_score(severity),
                    "recommendation": f"Remove or restrict access to {item['path']} on the web server.",
                    "category": "SensitiveFile",
                    "confidence": 90,
                    "metadata": {
                        "path": item["path"],
                        "url": item["url"],
                        "status_code": item["status_code"],
                    },
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "files": results,
            "accessible_count": len(accessible),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, base_url: str, path: str) -> Dict[str, Any]:
        url = urljoin(base_url, path)
        try:
            response, _ = self.client.get(url)
            status_code = response.status_code
        except Exception:
            return {"path": path, "url": url, "status_code": None, "accessible": False}
        return {"path": path, "url": url, "status_code": status_code, "accessible": status_code == 200}
