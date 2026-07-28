from __future__ import annotations

import concurrent.futures
from typing import Any, Dict, List
from urllib.parse import urljoin

from risk.scoring import Scoring

CANDIDATES = [
    "backup.zip",
    "backup.tar",
    "backup.tar.gz",
    "backup.gz",
    "backup.old",
    "site.zip",
    "site.tar.gz",
    "www.zip",
    "web.zip",
    "app.zip",
    "old.zip",
    "old.tar.gz",
    "database.tar.gz",
    "db_backup.sql.gz",
    "index.php.bak",
    "index.php.old",
    "index.php.orig",
    "index.html.bak",
    "index.html.old",
]


class BackupFileDetector:
    """Probes for common backup-file naming patterns (.zip/.tar/.gz/.bak/.old/.orig)."""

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
            findings.append(
                {
                    "type": "backup_file_exposed",
                    "title": f"Backup file accessible: {item['path']}",
                    "description": f"{item['url']} returned HTTP {item['status_code']}.",
                    "severity": "High",
                    "risk_score": Scoring.severity_to_score("High"),
                    "recommendation": f"Remove the backup file {item['path']} from the public web root.",
                    "category": "Backup",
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
