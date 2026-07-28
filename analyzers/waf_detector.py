from __future__ import annotations

import re
from typing import Any, Dict, List

from risk.scoring import Scoring

# Passive only: read from the headers/cookies of the normal page response already
# fetched by the scanner. No probe/attack-style requests are sent to trigger a WAF block.
WAF_SIGNATURES: List[Dict[str, Any]] = [
    {
        "name": "Cloudflare WAF",
        "headers": {"server": r"cloudflare", "cf-ray": r".*"},
        "cookie_patterns": [],
    },
    {
        "name": "ModSecurity",
        "headers": {"server": r"mod_security|modsecurity", "x-mod-security-message": r".*"},
        "cookie_patterns": [],
    },
    {
        "name": "AWS WAF",
        "headers": {"x-amzn-waf-action": r".*"},
        "cookie_patterns": [],
    },
    {
        "name": "Imperva Incapsula",
        "headers": {"x-iinfo": r".*"},
        "cookie_patterns": [r"^incap_ses_", r"^visid_incap_"],
    },
    {
        "name": "Sucuri",
        "headers": {"x-sucuri-id": r".*", "x-sucuri-cache": r".*"},
        "cookie_patterns": [r"^sucuri-"],
    },
]


class WAFDetector:
    """Infers the presence of a WAF from response headers/cookies (no active probing)."""

    def analyze(self, headers: Dict[str, str], cookie_names: List[str]) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        detected: List[Dict[str, Any]] = []

        for signature in WAF_SIGNATURES:
            matched_headers = [
                header_name
                for header_name, pattern in signature["headers"].items()
                if normalized_headers.get(header_name)
                and re.search(pattern, normalized_headers[header_name], re.IGNORECASE)
            ]
            matched_cookie = any(
                re.search(pattern, cookie, re.IGNORECASE)
                for pattern in signature["cookie_patterns"]
                for cookie in cookie_names
            )
            if matched_headers or matched_cookie:
                confidence = min(90, 60 + len(matched_headers) * 15 + (10 if matched_cookie else 0))
                detected.append(
                    {
                        "name": signature["name"],
                        "confidence": confidence,
                        "matched_headers": matched_headers,
                        "matched_cookie": matched_cookie,
                    }
                )

        findings = [
            {
                "type": "waf_detected",
                "title": f"{item['name']} detected in front of the target",
                "description": f"Response headers/cookies indicate {item['name']} is present.",
                "severity": "Info",
                "risk_score": Scoring.severity_to_score("Info"),
                "recommendation": f"Confirm {item['name']} rules cover the application's attack surface.",
                "category": "WAF",
                "confidence": item["confidence"],
                "metadata": {},
            }
            for item in detected
        ]
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected": detected,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
