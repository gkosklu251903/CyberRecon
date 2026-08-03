"""Ders 43 - Decision Engine 2.0's output model.

A Decision is CyberRecon's answer to "what should I analyze next, and why" - never an
instruction to exploit anything. It is produced by correlating evidence/vulnerabilities/
secrets/privilege indicators for one asset (or the target as a whole) into a single
scored, explainable recommendation (item 3).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Item 4 - the closed vocabulary of decision categories.
CATEGORY_RECON = "RECON"
CATEGORY_ENUMERATION = "ENUMERATION"
CATEGORY_WEB_ANALYSIS = "WEB_ANALYSIS"
CATEGORY_VULNERABILITY = "VULNERABILITY"
CATEGORY_SECRET = "SECRET"
CATEGORY_CREDENTIAL = "CREDENTIAL"
CATEGORY_PRIVILEGE = "PRIVILEGE"
CATEGORY_CONFIGURATION = "CONFIGURATION"
CATEGORY_EVIDENCE = "EVIDENCE"
CATEGORY_MANUAL_REVIEW = "MANUAL_REVIEW"

CATEGORIES = (
    CATEGORY_RECON,
    CATEGORY_ENUMERATION,
    CATEGORY_WEB_ANALYSIS,
    CATEGORY_VULNERABILITY,
    CATEGORY_SECRET,
    CATEGORY_CREDENTIAL,
    CATEGORY_PRIVILEGE,
    CATEGORY_CONFIGURATION,
    CATEGORY_EVIDENCE,
    CATEGORY_MANUAL_REVIEW,
)

# Item 5 - priority band labels (item 8 maps a numeric score onto these).
PRIORITY_CRITICAL = "CRITICAL"
PRIORITY_HIGH = "HIGH"
PRIORITY_MEDIUM = "MEDIUM"
PRIORITY_LOW = "LOW"
PRIORITY_INFO = "INFO"

PRIORITIES = (PRIORITY_CRITICAL, PRIORITY_HIGH, PRIORITY_MEDIUM, PRIORITY_LOW, PRIORITY_INFO)
PRIORITY_RANK = {label: rank for rank, label in enumerate(PRIORITIES)}

# Item 21 - safe analysis actions only. Never an exploitation step.
ACTION_RUN_RECON = "RUN_RECON"
ACTION_ENUMERATE_SERVICE = "ENUMERATE_SERVICE"
ACTION_ENUMERATE_WEB = "ENUMERATE_WEB"
ACTION_ANALYZE_HEADERS = "ANALYZE_HEADERS"
ACTION_ANALYZE_TECHNOLOGY = "ANALYZE_TECHNOLOGY"
ACTION_REVIEW_SECRET = "REVIEW_SECRET"
ACTION_REVIEW_VULNERABILITY = "REVIEW_VULNERABILITY"
ACTION_REVIEW_PRIVILEGE = "REVIEW_PRIVILEGE"
ACTION_COLLECT_EVIDENCE = "COLLECT_EVIDENCE"
ACTION_MANUAL_REVIEW = "MANUAL_REVIEW"

ACTIONS = (
    ACTION_RUN_RECON,
    ACTION_ENUMERATE_SERVICE,
    ACTION_ENUMERATE_WEB,
    ACTION_ANALYZE_HEADERS,
    ACTION_ANALYZE_TECHNOLOGY,
    ACTION_REVIEW_SECRET,
    ACTION_REVIEW_VULNERABILITY,
    ACTION_REVIEW_PRIVILEGE,
    ACTION_COLLECT_EVIDENCE,
    ACTION_MANUAL_REVIEW,
)

STATUS_OPEN = "OPEN"
STATUS_ACKNOWLEDGED = "ACKNOWLEDGED"
STATUS_RESOLVED = "RESOLVED"
STATUS_DISMISSED = "DISMISSED"

STATUSES = (STATUS_OPEN, STATUS_ACKNOWLEDGED, STATUS_RESOLVED, STATUS_DISMISSED)


@dataclass
class DecisionReason(object):
    """Item 13 - one rule's contribution to a Decision's score, so `decision explain`
    (item 32) can show the "+20 Public exposure" style breakdown instead of a bare
    number."""

    rule_id: str
    description: str
    evidence_ids: List[str] = field(default_factory=list)
    weight: float = 0.0
    contribution: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "evidence_ids": list(self.evidence_ids),
            "weight": self.weight,
            "contribution": self.contribution,
        }


@dataclass
class Decision(object):
    """Item 3's Decision model."""

    id: str
    title: str
    category: str
    priority: str = PRIORITY_INFO
    confidence: float = 0.0
    score: int = 0
    reason: str = ""
    reasons: List[DecisionReason] = field(default_factory=list)
    evidence_ids: List[str] = field(default_factory=list)
    related_assets: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)
    next_action: str = ACTION_MANUAL_REVIEW
    next_action_detail: str = ""
    status: str = STATUS_OPEN
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category,
            "priority": self.priority,
            "confidence": round(self.confidence, 2),
            "score": self.score,
            "reason": self.reason,
            "reasons": [item.to_dict() for item in self.reasons],
            "evidence_ids": list(self.evidence_ids),
            "related_assets": list(self.related_assets),
            "mitre_techniques": list(self.mitre_techniques),
            "next_action": self.next_action,
            "next_action_detail": self.next_action_detail,
            "status": self.status,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Decision":
        reasons = [
            DecisionReason(
                rule_id=item.get("rule_id", ""),
                description=item.get("description", ""),
                evidence_ids=list(item.get("evidence_ids", [])),
                weight=item.get("weight", 0.0),
                contribution=item.get("contribution", 0.0),
            )
            for item in data.get("reasons", [])
        ]
        return cls(
            id=data["id"],
            title=data.get("title", ""),
            category=data.get("category", CATEGORY_MANUAL_REVIEW),
            priority=data.get("priority", PRIORITY_INFO),
            confidence=data.get("confidence", 0.0),
            score=data.get("score", 0),
            reason=data.get("reason", ""),
            reasons=reasons,
            evidence_ids=list(data.get("evidence_ids", [])),
            related_assets=list(data.get("related_assets", [])),
            mitre_techniques=list(data.get("mitre_techniques", [])),
            next_action=data.get("next_action", ACTION_MANUAL_REVIEW),
            next_action_detail=data.get("next_action_detail", ""),
            status=data.get("status", STATUS_OPEN),
            metadata=dict(data.get("metadata", {})),
        )
