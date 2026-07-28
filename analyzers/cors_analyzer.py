from __future__ import annotations

from typing import Any, Dict

from risk.scoring import Scoring

PROBE_ORIGIN = "https://cyberrecon-cors-probe.invalid"


class CORSAnalyzer:
    """Reads CORS response headers and actively probes for reflected-origin misconfiguration."""

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, base_url: str, headers: Dict[str, str]) -> Dict[str, Any]:
        acao = headers.get("Access-Control-Allow-Origin")
        acah = headers.get("Access-Control-Allow-Headers")
        acam = headers.get("Access-Control-Allow-Methods")
        acac = (headers.get("Access-Control-Allow-Credentials") or "").lower() == "true"

        reflects_arbitrary_origin = False
        probe_error = None
        try:
            response, _ = self.client.get(base_url, headers={"Origin": PROBE_ORIGIN})
            reflects_arbitrary_origin = response.headers.get("Access-Control-Allow-Origin") == PROBE_ORIGIN
        except Exception as exc:  # noqa: BLE001 - probe failures shouldn't break the scan
            probe_error = str(exc)

        findings = []
        if reflects_arbitrary_origin and acac:
            findings.append(
                self._finding(
                    "cors_wildcard_credentials",
                    "CORS reflects arbitrary Origin with credentials allowed",
                    "The server reflects any Origin back in Access-Control-Allow-Origin while "
                    "Access-Control-Allow-Credentials is true, letting any website read authenticated responses.",
                    "Critical",
                    "Restrict Access-Control-Allow-Origin to a fixed allow-list; never combine a "
                    "reflected/wildcard origin with Allow-Credentials: true.",
                )
            )
        elif reflects_arbitrary_origin:
            findings.append(
                self._finding(
                    "cors_reflected_origin",
                    "CORS reflects arbitrary Origin",
                    "The server echoes back any Origin header in Access-Control-Allow-Origin.",
                    "Medium",
                    "Restrict Access-Control-Allow-Origin to a known allow-list of trusted origins.",
                )
            )
        elif acao == "*" and acac:
            findings.append(
                self._finding(
                    "cors_wildcard_credentials",
                    "Wildcard CORS Origin with credentials allowed",
                    "Access-Control-Allow-Origin is '*' while Allow-Credentials is true, which browsers "
                    "should reject but misconfigured or legacy clients may still honor.",
                    "High",
                    "Never combine a wildcard origin with Allow-Credentials: true.",
                )
            )
        elif acao == "*":
            findings.append(
                self._finding(
                    "cors_wildcard_origin",
                    "Wildcard CORS Origin",
                    "Access-Control-Allow-Origin is '*', allowing any website to read responses.",
                    "Low",
                    "Scope Access-Control-Allow-Origin to only the origins that need access.",
                )
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "access_control_allow_origin": acao,
            "access_control_allow_headers": acah,
            "access_control_allow_methods": acam,
            "access_control_allow_credentials": acac,
            "reflects_arbitrary_origin": reflects_arbitrary_origin,
            "probe_error": probe_error,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _finding(self, finding_type: str, title: str, description: str, severity: str, recommendation: str):
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "CORS",
            "confidence": 85,
            "metadata": {},
        }
