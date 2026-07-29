from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass(frozen=True)
class Recommendation:
    """A single, deduplicated recommendation (Ders 25) - not just *what* to fix, but why
    (evidence), how it connects to MITRE/OWASP, and how to prioritize it
    (priority/impact/effort/score)."""

    id: str
    category: str
    title: str
    remediation: str
    priority: str
    impact: str
    effort: str
    score: int
    confidence: float
    confidence_label: str
    finding_ids: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    owasp: List[str] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "title": self.title,
            "remediation": self.remediation,
            "priority": self.priority,
            "impact": self.impact,
            "effort": self.effort,
            "score": self.score,
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
            "finding_ids": self.finding_ids,
            "evidence": self.evidence,
            "owasp": self.owasp,
            "mitre": self.mitre,
        }
