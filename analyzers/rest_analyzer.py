from __future__ import annotations

from typing import Any, Dict, List

from risk.scoring import Scoring

METHODS_OF_INTEREST = ("GET", "POST", "PUT", "DELETE", "PATCH")
# PUT/DELETE/PATCH are only ever *advertised* here via the Allow header from an OPTIONS
# probe - we never actually issue them, since a real PUT/DELETE/PATCH could mutate state
# on the target.
STATE_CHANGING_METHODS = {"PUT", "DELETE", "PATCH"}


class RESTAnalyzer:
    """Probes discovered endpoints with OPTIONS to determine supported HTTP methods."""

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        results = [self._probe(endpoint) for endpoint in endpoints]

        findings = self._build_findings(results)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "endpoints": results,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, endpoint: Dict[str, Any]) -> Dict[str, Any]:
        url = endpoint["url"]
        result: Dict[str, Any] = {
            "path": endpoint["path"],
            "url": url,
            "allow_header": None,
            "methods": [],
        }
        try:
            response, _ = self.client.options(url)
        except Exception:
            return result

        allow = response.headers.get("Allow") or response.headers.get("Access-Control-Allow-Methods")
        result["allow_header"] = allow
        if allow:
            result["methods"] = sorted(
                {method.strip().upper() for method in allow.split(",")} & set(METHODS_OF_INTEREST)
            )
        return result

    def _build_findings(self, results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for item in results:
            risky = STATE_CHANGING_METHODS & set(item["methods"])
            if not risky:
                continue
            findings.append(
                {
                    "type": "state_changing_method_allowed",
                    "title": f"State-changing HTTP methods allowed on {item['path']}",
                    "description": f"{item['url']} advertises {', '.join(sorted(risky))} via "
                    "Allow/Access-Control-Allow-Methods.",
                    "severity": "Medium",
                    "risk_score": Scoring.severity_to_score("Medium"),
                    "recommendation": f"Confirm {item['path']} enforces authentication/authorization "
                    f"before allowing {', '.join(sorted(risky))}.",
                    "category": "API",
                    "confidence": 60,
                    "metadata": {"methods": item["methods"]},
                }
            )
        return findings
