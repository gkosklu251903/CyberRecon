from __future__ import annotations

import re
from typing import Any, Dict, List
from urllib.parse import urljoin, urlparse

from risk.scoring import Scoring

MAX_JS_FILES = 15

SECRET_PATTERNS = [
    {"name": "AWS Access Key ID", "pattern": r"AKIA[0-9A-Z]{16}", "confidence": "High"},
    {
        "name": "AWS Secret Access Key",
        "pattern": r"(?i)aws(?:_|-)?secret(?:_|-)?(?:access)?(?:_|-)?key[\"']?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']",
        "confidence": "High",
    },
    {"name": "Google API Key", "pattern": r"AIza[0-9A-Za-z_\-]{35}", "confidence": "High"},
    {"name": "Slack Token", "pattern": r"xox[baprs]-[0-9a-zA-Z-]{10,48}", "confidence": "High"},
    {"name": "Stripe Live Key", "pattern": r"(?:sk|pk)_live_[0-9a-zA-Z]{20,}", "confidence": "High"},
    {
        "name": "Private Key Block",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "confidence": "High",
    },
    {
        "name": "JWT-like Token",
        "pattern": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        "confidence": "High",
    },
    {
        "name": "Slack Webhook URL",
        "pattern": r"https://hooks\.slack\.com/services/[A-Za-z0-9/]+",
        "confidence": "High",
    },
    {
        "name": "Discord Webhook URL",
        "pattern": r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+",
        "confidence": "High",
    },
    {
        "name": "Cloud Storage Endpoint",
        "pattern": r"https://[a-zA-Z0-9.\-]+\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com"
        r"|https://storage\.googleapis\.com/[a-zA-Z0-9\-_/.]+",
        "confidence": "Medium",
    },
    {
        "name": "Possible OAuth Client ID/Secret",
        "pattern": r"(?i)client[_-]?(?:id|secret)[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9\-_.]{10,64})[\"']",
        "confidence": "Medium",
    },
    {
        "name": "Possible API Key",
        "pattern": r"(?i)(?:api[_-]?key|apikey)[\"']?\s*[:=]\s*[\"']([a-zA-Z0-9_\-]{16,64})[\"']",
        "confidence": "Medium",
    },
    {
        "name": "Possible Generic Secret",
        "pattern": r"(?i)(?:secret|password|passwd|pwd)[\"']?\s*[:=]\s*[\"']([^\"']{6,64})[\"']",
        "confidence": "Low",
    },
]

ENV_VAR_NAMES = [
    "DB_HOST",
    "DB_NAME",
    "DB_USER",
    "DB_PASSWORD",
    "DB_PASS",
    "API_KEY",
    "SECRET_KEY",
    "SESSION_SECRET",
    "TOKEN",
    "ACCESS_TOKEN",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "STRIPE_SECRET_KEY",
    "MAIL_PASSWORD",
]

DEBUG_PATTERNS = [
    r"Fatal error:",
    r"Warning:.{0,80}on line \d+",
    r"Traceback \(most recent call last\)",
    r"APP_DEBUG\s*=\s*true",
    r"DEBUG\s*=\s*True",
    r"Stack trace:",
    r"Exception in thread",
]

PLACEHOLDER_VALUES = {
    "xxxxxxxx",
    "changeme",
    "example",
    "your_api_key",
    "your_api_key_here",
    "replace_me",
    "insert_key_here",
    "<key>",
    "****",
    "null",
    "none",
    "undefined",
    "true",
    "false",
    "",
}

_CONFIDENCE_TO_SEVERITY = {"High": "Critical", "Medium": "High", "Low": "Medium"}


def _mask(value: str) -> str:
    if len(value) <= 6:
        return value[:2] + "*" * max(len(value) - 2, 1)
    visible = value[:8]
    return visible + "*" * min(len(value) - 8, 16)


class SecretScanner:
    """Scans HTML and downloaded JS files for likely secrets, env-var exposure, and debug info."""

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, soup, base_url: str, html_text: str) -> Dict[str, Any]:
        matches = self._scan_text(html_text, "HTML/inline script")

        js_files_scanned: List[Dict[str, Any]] = []
        for url in self._collect_script_urls(soup, base_url)[:MAX_JS_FILES]:
            try:
                response, _ = self.client.get(url)
                text = response.text
            except Exception:
                continue
            found = self._scan_text(text, url)
            js_files_scanned.append({"url": url, "matches_count": len(found)})
            matches.extend(found)

        findings: List[Dict[str, Any]] = []
        for match in matches:
            findings.append(
                {
                    "type": match["finding_type"],
                    "title": f"{match['kind']} found in {match['source']}",
                    "description": f"Pattern matching {match['kind']} detected (masked: {match['masked_value']}).",
                    "severity": match["severity"],
                    "risk_score": Scoring.severity_to_score(match["severity"]),
                    "recommendation": match["recommendation"],
                    "category": "Secret",
                    "confidence": {"High": 90, "Medium": 65, "Low": 35}[match["confidence"]],
                    "metadata": {"masked_value": match["masked_value"], "source": match["source"]},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "matches": matches[:50],
            "match_count": len(matches),
            "js_files_scanned": js_files_scanned,
            "total_risk_score": total_risk_score,
            "recommendations": list(dict.fromkeys(f["recommendation"] for f in findings)),
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _collect_script_urls(self, soup, base_url: str) -> List[str]:
        base_host = urlparse(base_url).hostname or ""
        urls = []
        for script in soup.find_all("script"):
            src = script.get("src")
            if not src:
                continue
            absolute_url = urljoin(base_url, src)
            # Same-host scripts are more likely to embed real app secrets than third-party CDNs.
            if urlparse(absolute_url).hostname == base_host:
                urls.append(absolute_url)
        return list(dict.fromkeys(urls))

    def _scan_text(self, text: str, source: str) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []

        for spec in SECRET_PATTERNS:
            for match in re.finditer(spec["pattern"], text):
                # Mask/placeholder-check the captured secret value itself when the pattern
                # has a capture group (e.g. `api_key = "<value>"`), not the whole match
                # (which would otherwise include the unmasked `api_key = ` prefix).
                value = match.group(1) if match.groups() else match.group(0)
                if self._is_placeholder(value):
                    continue
                results.append(
                    {
                        "finding_type": "possible_secret",
                        "kind": spec["name"],
                        "confidence": spec["confidence"],
                        "severity": _CONFIDENCE_TO_SEVERITY[spec["confidence"]],
                        "masked_value": _mask(value),
                        "source": source,
                        "recommendation": "Remove hard-coded secrets from client-side code; "
                        "rotate any exposed credentials immediately.",
                    }
                )

        for env_name in ENV_VAR_NAMES:
            pattern = rf"\b{re.escape(env_name)}\b\s*[:=]\s*[\"']?([^\s\"';,}}]{{3,80}})[\"']?"
            for match in re.finditer(pattern, text):
                value = match.group(1)
                if self._is_placeholder(value):
                    continue
                results.append(
                    {
                        "finding_type": "env_var_exposure",
                        "kind": f"Environment variable: {env_name}",
                        "confidence": "Medium",
                        "severity": "Medium",
                        "masked_value": _mask(value),
                        "source": source,
                        "recommendation": "Do not expose environment variable values to client-side "
                        "code or public responses.",
                    }
                )

        for pattern in DEBUG_PATTERNS:
            if re.search(pattern, text):
                results.append(
                    {
                        "finding_type": "debug_info_exposed",
                        "kind": "Debug information",
                        "confidence": "Medium",
                        "severity": "Medium",
                        "masked_value": "-",
                        "source": source,
                        "recommendation": "Disable debug mode and verbose error output in production.",
                    }
                )
                break  # one debug-info finding per source is enough signal

        return results

    def _is_placeholder(self, value: str) -> bool:
        return value.strip().lower() in PLACEHOLDER_VALUES
