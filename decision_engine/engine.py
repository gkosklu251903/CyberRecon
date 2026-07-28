from typing import Any, Dict, List, Set

from decision_engine.mappings import Mappings
from decision_engine.recommendations import RecommendationEngine
from decision_engine.service_rules import ServiceDecisionRules
from models.finding import Finding
from risk.risk_engine import RiskEngine


class DecisionEngine:
    """Tarama ve analiz sonuçlarını karar önerilerine dönüştürür."""

    RISK_LEVELS = [
        (0, "Low"),
        (20, "Medium"),
        (40, "High"),
        (60, "Critical"),
    ]

    def __init__(self) -> None:
        self.service_rules = ServiceDecisionRules()
        self.risk_engine = RiskEngine()
        self.recommendation_engine = RecommendationEngine()
        self.mappings = Mappings()

    def evaluate(
        self,
        target: str,
        headers_payload: Dict[str, Any],
        tech_payload: Dict[str, Any],
        network_payload: Dict[str, Any],
        content_payload: Dict[str, Any],
        service_payload: Dict[str, Any] | None = None,
        web_analysis_payload: Dict[str, Any] | None = None,
        secret_discovery_payload: Dict[str, Any] | None = None,
        api_payload: Dict[str, Any] | None = None,
        tech_fingerprint_payload: Dict[str, Any] | None = None,
        auth_session_payload: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        header_score = headers_payload.get("total_risk_score", 0)
        tech_score = tech_payload.get("total_risk_score", 0)
        network_score = network_payload.get("total_risk_score", 0)
        content_score = content_payload.get("total_risk_score", 0)
        service_score = service_payload.get("total_risk_score", 0) if service_payload else 0
        web_analysis_score = web_analysis_payload.get("total_risk_score", 0) if web_analysis_payload else 0
        secret_discovery_score = (
            secret_discovery_payload.get("total_risk_score", 0) if secret_discovery_payload else 0
        )
        api_score = api_payload.get("total_risk_score", 0) if api_payload else 0
        tech_fingerprint_score = (
            tech_fingerprint_payload.get("total_risk_score", 0) if tech_fingerprint_payload else 0
        )
        auth_session_score = auth_session_payload.get("total_risk_score", 0) if auth_session_payload else 0
        total_score = (
            header_score
            + tech_score
            + network_score
            + content_score
            + service_score
            + web_analysis_score
            + secret_discovery_score
            + api_score
            + tech_fingerprint_score
            + auth_session_score
        )

        findings = self._collect_findings(
            headers_payload,
            network_payload,
            content_payload,
            service_payload,
            web_analysis_payload,
            secret_discovery_payload,
            api_payload,
            tech_fingerprint_payload,
            auth_session_payload,
        )

        owasp_top10 = self._merge_unique(
            headers_payload.get("owasp_top10", []),
            self._aggregate_owasp(tech_payload.get("technology_findings", [])),
            network_payload.get("owasp_top10", []),
            content_payload.get("owasp_top10", []),
            [item for finding in findings for item in finding.owasp_top10],
        )

        mitre_techniques = self._aggregate_mitre(tech_payload.get("technology_findings", []))
        mitre_techniques.update(item for finding in findings for item in finding.mitre_techniques)

        risk_summary = self.risk_engine.score_findings(findings)
        intelligence = self.risk_engine.build_intelligence(findings)
        asset_summary = self.risk_engine.build_asset_summary(
            target,
            {
                "network_report": network_payload,
                "port_report": service_payload or {},
                "technology_report": tech_payload,
            },
        )

        recommendations = self._build_recommendations(
            headers_payload,
            tech_payload,
            network_payload,
            content_payload,
            service_payload,
            web_analysis_payload,
            secret_discovery_payload,
            api_payload,
            tech_fingerprint_payload,
            auth_session_payload,
        )
        next_steps = []
        if service_payload:
            next_steps = self.recommendation_engine.build_next_steps(
                service_payload.get("service_findings", []),
                tech_payload.get("technology_findings", []),
            )

        return {
            "header_score": header_score,
            "technology_score": tech_score,
            "network_score": network_score,
            "content_score": content_score,
            "service_score": service_score,
            "web_analysis_score": web_analysis_score,
            "secret_discovery_score": secret_discovery_score,
            "api_score": api_score,
            "tech_fingerprint_score": tech_fingerprint_score,
            "auth_session_score": auth_session_score,
            "total_risk_score": total_score,
            "risk_level": self.get_risk_level(total_score),
            "owasp_top10": sorted(owasp_top10),
            "mitre_techniques": sorted(mitre_techniques),
            "recommendations": recommendations,
            "next_steps": next_steps,
            "findings": [finding.to_dict() for finding in findings],
            "risk_summary": risk_summary,
            "intelligence": intelligence,
            "asset_summary": asset_summary,
            "decision_payload": {
                "header_payload": headers_payload,
                "technology_payload": tech_payload,
                "network_payload": network_payload,
                "content_payload": content_payload,
                "service_payload": service_payload,
                "web_analysis_payload": web_analysis_payload,
                "secret_discovery_payload": secret_discovery_payload,
                "api_payload": api_payload,
                "tech_fingerprint_payload": tech_fingerprint_payload,
                "auth_session_payload": auth_session_payload,
                "summary": {
                    "total_risk_score": total_score,
                    "risk_level": self.get_risk_level(total_score),
                    "owasp_top10": sorted(owasp_top10),
                    "mitre_techniques": sorted(mitre_techniques),
                },
            },
        }

    def get_risk_level(self, score: int) -> str:
        level = "Critical"
        for threshold, name in self.RISK_LEVELS:
            if score < threshold:
                break
            level = name
        return level

    def _collect_findings(
        self,
        headers_payload: Dict[str, Any],
        network_payload: Dict[str, Any],
        content_payload: Dict[str, Any],
        service_payload: Dict[str, Any] | None = None,
        web_analysis_payload: Dict[str, Any] | None = None,
        secret_discovery_payload: Dict[str, Any] | None = None,
        api_payload: Dict[str, Any] | None = None,
        tech_fingerprint_payload: Dict[str, Any] | None = None,
        auth_session_payload: Dict[str, Any] | None = None,
    ) -> List[Finding]:
        findings: List[Finding] = []

        for finding in headers_payload.get("decision_payload", {}).get("header_findings", []):
            findings.append(
                Finding(
                    title=finding["name"],
                    description=finding["description"],
                    severity=finding["severity"],
                    risk_score=finding["risk_score"],
                    owasp_top10=finding.get("owasp_top10", []),
                    mitre_techniques=[],
                    recommendation=finding["recommendation"],
                    confidence=90,
                    category="Header",
                    metadata={"present": finding["present"], "value": finding["value"]},
                )
            )

        if service_payload:
            for finding in service_payload.get("service_findings", []):
                findings.append(
                    Finding(
                        title=f"Port {finding['port']} {finding.get('service', 'Unknown')}",
                        description=finding.get("banner", ""),
                        severity=finding.get("risk_level", "Medium"),
                        risk_score=(
                            15
                            if finding.get("risk_level") == "High"
                            else 8 if finding.get("risk_level") == "Medium" else 4
                        ),
                        owasp_top10=self.mappings.get_owasp_for_service(finding.get("service", "")),
                        mitre_techniques=self.mappings.get_mitre_for_service(finding.get("service", "")),
                        recommendation=f"Inspect {finding.get('service', 'service')} on port {finding['port']}",
                        confidence=80,
                        category=finding.get("category", "Service"),
                        metadata={"port": finding["port"], "banner": finding.get("banner")},
                    )
                )

        for path_finding in (
            content_payload.get("decision_payload", {}).get("content_findings", {}).get("paths", [])
        ):
            severity = "High" if path_finding.get("path") in {"/.git/", "/.env"} else "Medium"
            score = 30 if path_finding.get("path") in {"/.git/", "/.env"} else 10
            findings.append(
                Finding(
                    title=path_finding.get("path", "Unknown path"),
                    description=f"Status {path_finding.get('status_code')}",
                    severity=severity,
                    risk_score=score,
                    owasp_top10=["A05:2021-Security Misconfiguration"] if severity != "Low" else [],
                    mitre_techniques=["T1565"] if path_finding.get("path") == "/.env" else [],
                    recommendation=f"Review exposed path {path_finding.get('path')}",
                    confidence=70,
                    category="Content",
                    metadata={"url": path_finding.get("url"), "status_code": path_finding.get("status_code")},
                )
            )

        findings.extend(self._findings_from_raw(web_analysis_payload, "WebAnalysis Finding", "WebAnalysis"))
        findings.extend(
            self._findings_from_raw(secret_discovery_payload, "Secret Discovery Finding", "SecretDiscovery")
        )
        findings.extend(self._findings_from_raw(api_payload, "API Discovery Finding", "API"))
        findings.extend(
            self._findings_from_raw(tech_fingerprint_payload, "Tech Fingerprint Finding", "TechFingerprint")
        )
        findings.extend(self._findings_from_raw(auth_session_payload, "Auth/Session Finding", "AuthSession"))

        return findings

    def _findings_from_raw(
        self,
        payload: Dict[str, Any] | None,
        default_title: str,
        default_category: str,
    ) -> List[Finding]:
        if not payload:
            return []

        findings: List[Finding] = []
        for raw in payload.get("decision_payload", {}).get("findings", []):
            findings.append(
                Finding(
                    title=raw.get("title", raw.get("type", default_title)),
                    description=raw.get("description", ""),
                    severity=raw.get("severity", "Medium"),
                    risk_score=raw.get("risk_score", 0),
                    owasp_top10=self.mappings.get_owasp_for_webfinding(raw.get("type", "")),
                    mitre_techniques=self.mappings.get_mitre_for_webfinding(raw.get("type", "")),
                    recommendation=raw.get("recommendation", ""),
                    confidence=raw.get("confidence", 70),
                    category=raw.get("category", default_category),
                    metadata=raw.get("metadata", {}),
                )
            )
        return findings

    def _merge_unique(self, *lists: List[str]) -> Set[str]:
        result: Set[str] = set()
        for items in lists:
            result.update(items)
        return result

    def _aggregate_owasp(self, technology_findings: List[Dict[str, Any]]) -> List[str]:
        owasp = []
        for finding in technology_findings:
            owasp.extend(finding.get("owasp_top10", []))
        return owasp

    def _aggregate_mitre(self, technology_findings: List[Dict[str, Any]]) -> Set[str]:
        mitre = set()
        for finding in technology_findings:
            mitre.update(finding.get("mitre_techniques", []))
        return mitre

    def _build_recommendations(
        self,
        headers_payload: Dict[str, Any],
        tech_payload: Dict[str, Any],
        network_payload: Dict[str, Any],
        content_payload: Dict[str, Any],
        service_payload: Dict[str, Any] | None = None,
        web_analysis_payload: Dict[str, Any] | None = None,
        secret_discovery_payload: Dict[str, Any] | None = None,
        api_payload: Dict[str, Any] | None = None,
        tech_fingerprint_payload: Dict[str, Any] | None = None,
        auth_session_payload: Dict[str, Any] | None = None,
    ) -> List[str]:
        recommendations = []
        recommendations.extend(headers_payload.get("recommendations", []))

        for finding in tech_payload.get("technology_findings", []):
            if finding.get("risk_score", 0) > 0:
                recommendations.append(f"{finding.get('name')}: {finding.get('recommendation')}")

        recommendations.extend(network_payload.get("recommendations", []))
        recommendations.extend(content_payload.get("recommendations", []))
        if service_payload:
            recommendations.extend(service_payload.get("recommendations", []))
            recommendations.extend(
                self.service_rules.build_recommendations(service_payload.get("service_findings", []))
            )
        if web_analysis_payload:
            recommendations.extend(web_analysis_payload.get("recommendations", []))
        if secret_discovery_payload:
            recommendations.extend(secret_discovery_payload.get("recommendations", []))
        if api_payload:
            recommendations.extend(api_payload.get("recommendations", []))
        if tech_fingerprint_payload:
            recommendations.extend(tech_fingerprint_payload.get("recommendations", []))
        if auth_session_payload:
            recommendations.extend(auth_session_payload.get("recommendations", []))

        return list(dict.fromkeys(recommendations))


def main() -> None:
    headers_payload = {
        "total_risk_score": 18,
        "owasp_top10": ["A05:2021-Security Misconfiguration"],
        "recommendations": ["Add X-Content-Type-Options: nosniff."],
    }
    tech_payload = {
        "total_risk_score": 6,
        "technology_findings": [
            {
                "name": "WordPress",
                "risk_score": 6,
                "recommendation": "Keep WordPress core, themes and plugins up to date.",
                "owasp_top10": ["A06:2021-Vulnerable and Outdated Components"],
                "mitre_techniques": ["T1190"],
            }
        ],
    }
    network_payload = {
        "total_risk_score": 5,
        "recommendations": ["HSTS header missing. Add Strict-Transport-Security."],
        "owasp_top10": [],
    }
    content_payload = {
        "total_risk_score": 10,
        "recommendations": [".env exposed. Secure environment files."],
        "owasp_top10": [],
    }

    engine = DecisionEngine()
    result = engine.evaluate(headers_payload, tech_payload, network_payload, content_payload)
    print(result)


if __name__ == "__main__":
    main()
