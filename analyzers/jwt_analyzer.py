from __future__ import annotations

import base64
import json
import re
import time
from typing import Any, Dict, List, Optional

from risk.scoring import Scoring

# Matches the three base64url segments of a JWT (header.payload.signature). Only ever
# decoded locally (base64, not encryption) - no signature verification or cracking.
JWT_PATTERN = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")


class JWTAnalyzer:
    """Finds JWTs in cookies/headers/HTML and structurally decodes them (header + payload
    only - never attempts signature verification or cracking)."""

    def analyze(
        self,
        cookies: Dict[str, str],
        headers: Dict[str, str],
        html: str,
    ) -> Dict[str, Any]:
        candidates: set = set()
        candidates.update(self._find_tokens(" ".join(cookies.values())))
        candidates.update(self._find_tokens(" ".join(headers.values())))
        candidates.update(self._find_tokens(html))

        tokens: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []
        for token in sorted(candidates):
            decoded = self._decode(token)
            if decoded is None:
                continue
            tokens.append(decoded)
            findings.extend(self._build_findings(decoded))

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected": len(tokens) > 0,
            "tokens": tokens,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _find_tokens(self, text: str) -> set:
        if not text:
            return set()
        return set(JWT_PATTERN.findall(text))

    def _decode(self, token: str) -> Optional[Dict[str, Any]]:
        parts = token.split(".")
        if len(parts) != 3:
            return None
        header = self._decode_segment(parts[0])
        payload = self._decode_segment(parts[1])
        if header is None or payload is None:
            return None

        exp = payload.get("exp")
        expired = None
        if isinstance(exp, (int, float)):
            expired = exp < time.time()

        return {
            "masked_token": self._mask(token),
            "header": header,
            "algorithm": header.get("alg"),
            "claims": sorted(payload.keys()),
            "expiration": exp,
            "expired": expired,
            "issuer": payload.get("iss"),
            "audience": payload.get("aud"),
        }

    def _decode_segment(self, segment: str) -> Optional[Dict[str, Any]]:
        padded = segment + "=" * (-len(segment) % 4)
        try:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            return json.loads(raw)
        except Exception:
            return None

    def _mask(self, token: str) -> str:
        if len(token) <= 20:
            return "*" * len(token)
        return f"{token[:10]}...{token[-6:]}"

    def _build_findings(self, decoded: Dict[str, Any]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        algorithm = (decoded.get("algorithm") or "").lower()

        if algorithm == "none":
            findings.append(
                self._finding(
                    "jwt_alg_none",
                    "JWT uses the 'none' algorithm",
                    f"Token {decoded['masked_token']} declares alg=none, which disables signature "
                    "verification entirely if the server doesn't explicitly reject it.",
                    "Critical",
                    "Reject tokens with alg=none server-side; pin an explicit expected algorithm.",
                )
            )
        if decoded.get("expiration") is None:
            findings.append(
                self._finding(
                    "jwt_missing_expiration",
                    "JWT has no expiration (exp) claim",
                    f"Token {decoded['masked_token']} has no exp claim, so it never expires once issued.",
                    "Medium",
                    "Add an exp claim so tokens are only valid for a bounded time window.",
                )
            )
        elif decoded.get("expired"):
            findings.append(
                self._finding(
                    "jwt_expired_still_present",
                    "Expired JWT observed in traffic",
                    f"Token {decoded['masked_token']} has already expired but was still present in "
                    "the response.",
                    "Low",
                    "Ensure expired tokens are cleared/rotated rather than left in cookies or storage.",
                )
            )

        return findings

    def _finding(
        self, finding_type: str, title: str, description: str, severity: str, recommendation: str
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "JWT",
            "confidence": 90,
            "metadata": {},
        }
