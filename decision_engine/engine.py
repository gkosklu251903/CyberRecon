from typing import Any, Dict, List, Set

from decision_engine.service_rules import ServiceDecisionRules


class DecisionEngine:
    """Tarama ve analiz sonuçlarını karar önerilerine dönüştürür."""

    RISK_LEVELS = [
        (0, "Low"),
        (20, "Medium"),
        (40, "High"),
        (60, "Critical"),
    ]

    def evaluate(
        self,
        headers_payload: Dict[str, Any],
        tech_payload: Dict[str, Any],
        network_payload: Dict[str, Any],
        content_payload: Dict[str, Any],
        service_payload: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        header_score = headers_payload.get("total_risk_score", 0)
        tech_score = tech_payload.get("total_risk_score", 0)
        network_score = network_payload.get("total_risk_score", 0)
        content_score = content_payload.get("total_risk_score", 0)
        service_score = service_payload.get("total_risk_score", 0) if service_payload else 0
        total_score = header_score + tech_score + network_score + content_score + service_score

        owasp_top10 = self._merge_unique(
            headers_payload.get("owasp_top10", []),
            self._aggregate_owasp(tech_payload.get("technology_findings", [])),
            network_payload.get("owasp_top10", []),
            content_payload.get("owasp_top10", []),
        )

        mitre_techniques = self._aggregate_mitre(tech_payload.get("technology_findings", []))

        recommendations = self._build_recommendations(
            headers_payload,
            tech_payload,
            network_payload,
            content_payload,
            service_payload,
        )

        return {
            "header_score": header_score,
            "technology_score": tech_score,
            "network_score": network_score,
            "content_score": content_score,
            "service_score": service_score,
            "total_risk_score": total_score,
            "risk_level": self.get_risk_level(total_score),
            "owasp_top10": sorted(owasp_top10),
            "mitre_techniques": sorted(mitre_techniques),
            "recommendations": recommendations,
            "decision_payload": {
                "header_payload": headers_payload,
                "technology_payload": tech_payload,
                "network_payload": network_payload,
                "content_payload": content_payload,
                "service_payload": service_payload,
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
            recommendations.extend(self.service_rules.build_recommendations(service_payload.get("service_findings", [])))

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
