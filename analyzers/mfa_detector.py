from __future__ import annotations

import re
from typing import Any, Dict, List

from risk.scoring import Scoring

# Passive keyword scan of page text - a detection here is a hint that MFA exists
# somewhere in the flow, not proof it's enforced.
MFA_SIGNATURES: Dict[str, List[str]] = {
    "TOTP": [r"\btotp\b", r"time-based one-time password"],
    "Authenticator App": [
        r"authenticator app",
        r"google authenticator",
        r"microsoft authenticator",
        r"\bauthy\b",
    ],
    "SMS": [r"sms code", r"sms verification", r"text message.*code", r"one-time code.*sms"],
    "Email Verification": [r"email verification", r"verify your email", r"verification code.*email"],
    "Security Key": [r"security key", r"\byubikey\b", r"\bwebauthn\b", r"\bu2f\b", r"\bfido2?\b"],
}


class MFADetector:
    """Scans page text for keyword hints of multi-factor authentication support."""

    def analyze(self, html: str) -> Dict[str, Any]:
        lowered = html.lower()
        detected: List[str] = [
            name
            for name, patterns in MFA_SIGNATURES.items()
            if any(re.search(pattern, lowered, re.IGNORECASE) for pattern in patterns)
        ]

        findings: List[Dict[str, Any]] = []
        if detected:
            findings.append(
                {
                    "type": "mfa_indicators_detected",
                    "title": f"MFA indicators detected ({', '.join(detected)})",
                    "description": "Page content references multi-factor authentication mechanisms.",
                    "severity": "Info",
                    "risk_score": Scoring.severity_to_score("Info"),
                    "recommendation": "Confirm MFA is enforced (not just optional) for sensitive accounts.",
                    "category": "MFA",
                    "confidence": 50,
                    "metadata": {"methods": detected},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected_methods": detected,
            "mfa_detected": len(detected) > 0,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
