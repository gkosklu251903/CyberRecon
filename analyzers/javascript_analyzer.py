from __future__ import annotations

import concurrent.futures
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

from risk.scoring import Scoring

MINIFIED_NAME_PATTERN = re.compile(r"\.min\.js(?:$|\?)", re.IGNORECASE)
MAX_SIZE_FETCHES = 15


class JavaScriptAnalyzer:
    """Catalogs inline/external JavaScript, flags minified files, and fetches sizes."""

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(self, soup, base_url: str) -> Dict[str, Any]:
        base_host = urlparse(base_url).hostname or ""

        inline_count = 0
        inline_bytes = 0
        external: List[Dict[str, Any]] = []

        for script in soup.find_all("script"):
            src = script.get("src")
            if not src:
                body = script.string or ""
                inline_count += 1
                inline_bytes += len(body.encode("utf-8", errors="ignore"))
                continue

            absolute_url = urljoin(base_url, src)
            host = urlparse(absolute_url).hostname or ""
            external.append(
                {
                    "url": absolute_url,
                    "internal": host == base_host,
                    "minified": bool(MINIFIED_NAME_PATTERN.search(absolute_url)),
                    "insecure": urlparse(absolute_url).scheme == "http",
                    "size_bytes": None,
                }
            )

        self._fetch_sizes(external)

        internal_files = [item for item in external if item["internal"]]
        external_files = [item for item in external if not item["internal"]]
        minified_count = sum(1 for item in external if item["minified"])
        insecure_files = [item for item in external if item["insecure"]]

        findings: List[Dict[str, Any]] = []
        if insecure_files and urlparse(base_url).scheme == "https":
            findings.append(
                {
                    "type": "mixed_content_script",
                    "title": "Mixed content: JavaScript loaded over HTTP",
                    "description": (
                        f"{len(insecure_files)} script(s) are loaded via plain HTTP on an HTTPS page, "
                        "allowing a network attacker to tamper with page behavior."
                    ),
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": "Serve all script assets over HTTPS.",
                    "category": "JavaScript",
                    "confidence": 90,
                    "metadata": {"scripts": [item["url"] for item in insecure_files]},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "inline_count": inline_count,
            "inline_bytes": inline_bytes,
            "internal": internal_files,
            "external": external_files,
            "minified_count": minified_count,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _fetch_sizes(self, external: List[Dict[str, Any]]) -> None:
        targets = external[:MAX_SIZE_FETCHES]
        if not targets:
            return
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._fetch_size, item["url"]): item for item in targets}
            for future in concurrent.futures.as_completed(futures):
                item = futures[future]
                item["size_bytes"] = future.result()

    def _fetch_size(self, url: str) -> Optional[int]:
        try:
            response, _ = self.client.get(url)
            return len(response.content)
        except Exception:
            return None
