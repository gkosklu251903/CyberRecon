from __future__ import annotations

import concurrent.futures
import re
from typing import Any, Dict, List
from urllib.parse import urljoin

from risk.scoring import Scoring

CANDIDATE_DIRS = [
    "/uploads/",
    "/backup/",
    "/backups/",
    "/files/",
    "/images/",
    "/assets/",
    "/logs/",
    # Remote URL path candidate, not a local filesystem temp dir.
    "/tmp/",  # nosec B108
    "/old/",
    "/admin/",
    "/data/",
]

SIGNATURES = [
    re.compile(r"Index of /", re.IGNORECASE),
    re.compile(r"<title>\s*Index of", re.IGNORECASE),
    re.compile(r"Parent Directory", re.IGNORECASE),
    re.compile(r"\[To Parent Directory\]", re.IGNORECASE),
    re.compile(r"Directory Listing For", re.IGNORECASE),
]


class DirectoryListingDetector:
    """Probes common directories for web-server autoindex ("Index of /") signatures."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, base_url: str) -> Dict[str, Any]:
        results: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, base_url, path): path for path in CANDIDATE_DIRS}
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())

        results.sort(key=lambda item: item["path"])
        listed = [item for item in results if item["listing_detected"]]

        findings: List[Dict[str, Any]] = []
        for item in listed:
            findings.append(
                {
                    "type": "directory_listing",
                    "title": f"Directory listing enabled: {item['path']}",
                    "description": f"{item['url']} returns an autoindex-style directory listing.",
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": f"Disable directory listing (autoindex) for {item['path']}.",
                    "category": "DirectoryListing",
                    "confidence": 85,
                    "metadata": {"path": item["path"], "url": item["url"]},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "directories": results,
            "listed_count": len(listed),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, base_url: str, path: str) -> Dict[str, Any]:
        url = urljoin(base_url, path)
        try:
            response, _ = self.client.get(url)
        except Exception:
            return {"path": path, "url": url, "status_code": None, "listing_detected": False}
        detected = response.status_code == 200 and any(
            pattern.search(response.text) for pattern in SIGNATURES
        )
        return {"path": path, "url": url, "status_code": response.status_code, "listing_detected": detected}
