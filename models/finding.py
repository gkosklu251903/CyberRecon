from dataclasses import dataclass
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    title: str
    description: str
    severity: str
    risk_score: int
    owasp_top10: List[str]
    mitre_techniques: List[str]
    recommendation: str
    confidence: int
    category: str
    metadata: Dict[str, Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "owasp_top10": self.owasp_top10,
            "mitre_techniques": self.mitre_techniques,
            "recommendation": self.recommendation,
            "confidence": self.confidence,
            "category": self.category,
            "metadata": self.metadata or {},
        }
