from __future__ import annotations

import base64
import hashlib
from typing import Any, Dict, Optional
from urllib.parse import urljoin

import mmh3


class FaviconAnalyzer:
    """Fetches the site favicon and computes hashes usable for tech fingerprinting.

    Uses the same mmh3(base64(bytes)) scheme popularized by Shodan/Censys, so the
    resulting hash can be cross-referenced against known favicon-hash databases.
    """

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, soup, base_url: str) -> Dict[str, Any]:
        favicon_url = self._find_favicon_url(soup, base_url)

        try:
            response, _ = self.client.get(favicon_url)
        except Exception:
            return self._not_found(favicon_url)

        if response.status_code != 200 or not response.content:
            return self._not_found(favicon_url)

        content = response.content
        mmh3_hash: Optional[int] = mmh3.hash(base64.encodebytes(content))
        sha256_hash = hashlib.sha256(content).hexdigest()

        return {
            "found": True,
            "url": favicon_url,
            "size_bytes": len(content),
            "mmh3_hash": mmh3_hash,
            "sha256": sha256_hash,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _find_favicon_url(self, soup, base_url: str) -> str:
        for rel_value in ("icon", "shortcut icon"):
            link = soup.find("link", rel=lambda v: v and rel_value in v.lower())
            href = link.get("href") if link else None
            if href and not href.lower().startswith("data:"):
                return urljoin(base_url, href)
        return urljoin(base_url, "/favicon.ico")

    def _not_found(self, favicon_url: str) -> Dict[str, Any]:
        return {
            "found": False,
            "url": favicon_url,
            "size_bytes": None,
            "mmh3_hash": None,
            "sha256": None,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }
