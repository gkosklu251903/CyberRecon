from dataclasses import dataclass
from typing import Any, Dict, List


@dataclass
class Report:
    target: str
    http: Dict[str, Any]
    dns: Dict[str, Any]
    ssl: Dict[str, Any]
    ports: List[Dict[str, Any]]
    technologies: List[Dict[str, Any]]
    findings: List[Dict[str, Any]]
    risk: Dict[str, Any]
    recommendations: List[str]
    owasp: List[str]
    mitre: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "http": self.http,
            "dns": self.dns,
            "ssl": self.ssl,
            "ports": self.ports,
            "technologies": self.technologies,
            "findings": self.findings,
            "risk": self.risk,
            "recommendations": self.recommendations,
            "owasp": self.owasp,
            "mitre": self.mitre,
        }
