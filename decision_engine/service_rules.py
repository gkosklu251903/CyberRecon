from typing import Any, Dict, List


class ServiceDecisionRules:
    SERVICE_RECOMMENDATIONS = {
        "SSH": "SSH Enumeration öneriliyor.",
        "FTP": "FTP Enumeration öneriliyor.",
        "SMTP": "Mail Enumeration öneriliyor.",
        "POP3": "Mail Enumeration öneriliyor.",
        "IMAP": "Mail Enumeration öneriliyor.",
        "HTTP": "HTTP Analysis öneriliyor.",
        "HTTPS": "HTTP Analysis öneriliyor.",
        "MySQL": "Database enumeration öneriliyor.",
        "PostgreSQL": "Database enumeration öneriliyor.",
        "Redis": "Database enumeration öneriliyor.",
        "MongoDB": "Database enumeration öneriliyor.",
        "SMB": "SMB Enumeration öneriliyor.",
        "RDP": "Remote access enumeration öneriliyor.",
        "VNC": "Remote access enumeration öneriliyor.",
    }

    CATEGORY_RECOMMENDATIONS = {
        "Web": "HTTP Analysis öneriliyor.",
        "Database": "Database enumeration öneriliyor.",
        "Mail": "Mail Enumeration öneriliyor.",
        "Remote Access": "Remote access enumeration öneriliyor.",
    }

    def build_recommendations(self, service_findings: List[Dict[str, Any]]) -> List[str]:
        recommendations = []
        for finding in service_findings:
            service_name = finding.get("service")
            category = finding.get("category")
            if service_name in self.SERVICE_RECOMMENDATIONS:
                recommendations.append(self.SERVICE_RECOMMENDATIONS[service_name])
            elif category in self.CATEGORY_RECOMMENDATIONS:
                recommendations.append(self.CATEGORY_RECOMMENDATIONS[category])

        return list(dict.fromkeys(recommendations))
