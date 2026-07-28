from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from risk.scoring import Scoring

# Order matters: OpenResty's Server header also contains "nginx" internals, so it must be
# checked before the generic Nginx pattern.
SERVER_SIGNATURES: List[Dict[str, Any]] = [
    {"name": "OpenResty", "pattern": r"openresty"},
    {"name": "LiteSpeed", "pattern": r"litespeed"},
    {"name": "Caddy", "pattern": r"caddy"},
    {"name": "IIS", "pattern": r"microsoft-iis|iis"},
    {"name": "Nginx", "pattern": r"nginx"},
    {"name": "Apache", "pattern": r"apache"},
]

# EOL/outdated major-version thresholds, kept intentionally coarse.
EOL_SERVER_MAJORS = {"Apache": (2, 2), "Nginx": (1, 14), "IIS": (7, 5)}

CDN_SIGNATURES: List[Dict[str, Any]] = [
    {
        "name": "Cloudflare",
        "headers": {"server": r"cloudflare", "cf-ray": r".*", "cf-cache-status": r".*"},
    },
    {
        "name": "Fastly",
        "headers": {"x-served-by": r"cache-", "fastly-debug-digest": r".*", "via": r"fastly"},
    },
    {
        "name": "Amazon CloudFront",
        "headers": {"x-amz-cf-id": r".*", "via": r"cloudfront"},
    },
    {
        "name": "Akamai",
        "headers": {"server": r"akamaighost", "x-akamai-transformed": r".*"},
    },
    {
        "name": "Varnish",
        "headers": {"x-varnish": r".*", "via": r"varnish"},
    },
]


class ServerDetector:
    """Detects the web server (Apache/Nginx/Caddy/IIS/LiteSpeed/OpenResty) and any
    reverse proxy / CDN (Cloudflare/Fastly/CloudFront/Akamai/Varnish) in front of it."""

    def analyze(self, headers: Dict[str, str]) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        server_value = normalized_headers.get("server", "")

        server = self._detect_server(server_value)
        cdns = self._detect_cdns(normalized_headers)

        findings = self._build_findings(server)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "server": server,
            "cdn": cdns,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _detect_server(self, server_value: str) -> Optional[Dict[str, Any]]:
        if not server_value:
            return None
        for signature in SERVER_SIGNATURES:
            match = re.search(signature["pattern"], server_value, re.IGNORECASE)
            if match:
                version = self._extract_version(server_value, match.end())
                return {
                    "name": signature["name"],
                    "version": version,
                    "version_status": self._classify_version(signature["name"], version),
                    "raw_header": server_value,
                    "confidence": 90,
                }
        return None

    def _detect_cdns(self, headers: Dict[str, str]) -> List[Dict[str, Any]]:
        detected: List[Dict[str, Any]] = []
        for signature in CDN_SIGNATURES:
            matched_headers = [
                header_name
                for header_name, pattern in signature["headers"].items()
                if headers.get(header_name) and re.search(pattern, headers[header_name], re.IGNORECASE)
            ]
            if matched_headers:
                detected.append(
                    {
                        "name": signature["name"],
                        "confidence": min(90, 60 + len(matched_headers) * 15),
                        "matched_headers": matched_headers,
                    }
                )
        return detected

    def _extract_version(self, value: str, name_end: int) -> Optional[str]:
        # Only look immediately after the matched server-name token (e.g. "nginx/1.18.0"),
        # not anywhere in the header - a proxy can prepend its own banner before it
        # (e.g. "cloudflare, nginx/1.18.0"), and a blind whole-string search would grab
        # whichever version-like number happens to come first instead.
        tail = value[name_end : name_end + 20]
        match = re.match(r"[/\s]?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", tail)
        return match.group(1) if match else None

    def _classify_version(self, name: str, version: Optional[str]) -> str:
        if not version:
            return "unknown"
        parts = version.split(".")
        try:
            major, minor = int(parts[0]), int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            return "unknown"
        threshold = EOL_SERVER_MAJORS.get(name)
        if threshold and (major, minor) < threshold:
            return "outdated"
        return "current"

    def _build_findings(self, server: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not server:
            return []

        findings: List[Dict[str, Any]] = []
        if server["version_status"] == "outdated":
            findings.append(
                self._finding(
                    "server_outdated_version",
                    f"{server['name']} appears to be running an outdated version",
                    f"Detected {server['name']} {server['version']}, which is behind currently "
                    "supported releases.",
                    "High",
                    f"Upgrade {server['name']} to a currently supported version.",
                    75,
                )
            )
        if server.get("version"):
            findings.append(
                self._finding(
                    "server_version_disclosure",
                    f"Web server version disclosed ({server['name']} {server['version']})",
                    f"The Server header ('{server['raw_header']}') reveals the exact web server "
                    "version, simplifying vulnerability targeting.",
                    "Low",
                    "Remove or minimize the version number in the Server header.",
                    80,
                )
            )
        return findings

    def _finding(
        self,
        finding_type: str,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        confidence: int,
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "Server",
            "confidence": confidence,
            "metadata": {},
        }
