from typing import Dict, List


class Mappings:
    SERVICE_TO_OWASP = {
        "FTP": ["A05:2021-Security Misconfiguration"],
        "SSH": ["A05:2021-Security Misconfiguration"],
        "HTTP": ["A05:2021-Security Misconfiguration"],
        "HTTPS": ["A05:2021-Security Misconfiguration"],
        "MySQL": ["A06:2021-Vulnerable and Outdated Components"],
    }

    SERVICE_TO_MITRE = {
        "FTP": ["T1190"],
        "SSH": ["T1190"],
        "HTTP": ["T1190"],
        "HTTPS": ["T1190"],
    }

    def get_owasp_for_service(self, service_name: str) -> List[str]:
        return self.SERVICE_TO_OWASP.get(service_name, [])

    def get_mitre_for_service(self, service_name: str) -> List[str]:
        return self.SERVICE_TO_MITRE.get(service_name, [])
