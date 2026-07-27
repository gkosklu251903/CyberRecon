from typing import Any, Dict, List


class RecommendationEngine:
    NEXT_MODULES = {
        "SSH": "SSH Enumerator",
        "FTP": "FTP Enumerator",
        "HTTP": "HTTP Analysis",
        "HTTPS": "HTTP Analysis",
        "MySQL": "Database Enumerator",
        "PostgreSQL": "Database Enumerator",
        "Redis": "Database Enumerator",
        "MongoDB": "Database Enumerator",
        "SMB": "SMB Enumerator",
    }

    def build_next_steps(
        self, service_findings: List[Dict[str, Any]], technologies: List[Dict[str, Any]]
    ) -> List[str]:
        recommendations: List[str] = []

        for service in service_findings:
            name = service.get("service")
            if name in self.NEXT_MODULES:
                recommendations.append(f"Detected {name} → Next Module: {self.NEXT_MODULES[name]}")

        for tech in technologies:
            if tech.get("name") == "WordPress":
                recommendations.append("Detected WordPress → Next Module: CMS Analyzer")
            if tech.get("name") == "Laravel":
                recommendations.append("Detected Laravel → Next Module: Framework Analyzer")

        return list(dict.fromkeys(recommendations))
