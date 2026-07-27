from typing import Any, Dict, List

from models.finding import Finding


class RiskEngine:
    RISK_THRESHOLDS = [
        (0, "Low"),
        (21, "Medium"),
        (51, "High"),
        (81, "Critical"),
    ]

    OWASP_MAPPING = {
        "missing_csp": ["A05:2021-Security Misconfiguration"],
        "missing_hsts": ["A02:2021-Cryptographic Failures", "A05:2021-Security Misconfiguration"],
        "exposed_env": ["A02:2021-Cryptographic Failures", "A05:2021-Security Misconfiguration"],
        "exposed_git": ["A01:2021-Broken Access Control"],
        "directory_listing": ["A05:2021-Security Misconfiguration"],
    }

    MITRE_MAPPING = {
        "ssh_open": ["T1190"],
        "http_open": ["T1190"],
        "ftp_open": ["T1190"],
        "exposed_env": ["T1565"],
        "exposed_git": ["T1591"],
    }

    def score_findings(self, findings: List[Finding]) -> Dict[str, Any]:
        score = sum(f.risk_score for f in findings)
        level = self.get_risk_level(score)
        owasp = sorted({item for finding in findings for item in finding.owasp_top10})
        mitre = sorted({item for finding in findings for item in finding.mitre_techniques})

        return {
            "total_score": score,
            "risk_level": level,
            "owasp_top10": owasp,
            "mitre_techniques": mitre,
        }

    def get_risk_level(self, score: int) -> str:
        level = "Critical"
        for threshold, name in self.RISK_THRESHOLDS:
            if score < threshold:
                break
            level = name
        return level

    def build_intelligence(self, findings: List[Finding]) -> Dict[str, Any]:
        categorized = {"Critical": [], "High": [], "Medium": [], "Low": [], "Info": []}
        for finding in findings:
            categorized.setdefault(finding.severity, []).append(finding.to_dict())

        return {
            "findings_by_severity": categorized,
            "summary": {
                "critical": len(categorized["Critical"]),
                "high": len(categorized["High"]),
                "medium": len(categorized["Medium"]),
                "low": len(categorized["Low"]),
                "info": len(categorized["Info"]),
            },
        }

    def build_asset_summary(self, target: str, data: Dict[str, Any]) -> Dict[str, Any]:
        open_ports = [entry["port"] for entry in data.get("ports", []) if entry["status"] == "OPEN"]
        technologies = [tech["name"] for tech in data.get("technologies", [])]
        return {
            "host": target,
            "ip": data.get("network_report", {}).get("ip_addresses", []),
            "open_ports": open_ports,
            "technologies": technologies,
            "risk": data.get("decision_report", {}).get("risk_level", "Unknown"),
        }

    def build_overall_report(self, data: Dict[str, Any], findings: List[Finding]) -> Dict[str, Any]:
        risk = self.score_findings(findings)
        intelligence = self.build_intelligence(findings)
        asset_summary = self.build_asset_summary(data["target"], data)

        return {
            "target": data["target"],
            "http": {
                "url": data["url"],
                "status": data["status"],
                "server": data["server"],
                "content_type": data["content_type"],
                "page_size": data["page_size"],
            },
            "dns": data["network_report"].get("dns_records", {}),
            "ssl": data["network_report"].get("ssl_info", {}),
            "ports": data["port_report"]["ports"],
            "technologies": data["technology_report"]["technologies"],
            "findings": [finding.to_dict() for finding in findings],
            "risk": risk,
            "recommendations": data["decision_report"]["recommendations"],
            "owasp": risk["owasp_top10"],
            "mitre": risk["mitre_techniques"],
            "asset_summary": asset_summary,
            "intelligence": intelligence,
        }

    def to_json_model(self, report: Dict[str, Any]) -> Dict[str, Any]:
        return report
