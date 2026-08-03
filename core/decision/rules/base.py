"""Ders 43 item 25/26 - the shared Rule interface.

Every rule module (exposure/vulnerability/secret/privilege/asset/correlation) implements
the same tiny contract: given one asset-group, return zero or more RuleMatch objects. A
rule that finds nothing to say about a group returns an empty list (item 26's "NO_MATCH"),
never raises. Keeping the interface this small is what item 25 means by "adding a new
rule stays easy" - core/decision/decision_engine.py never needs to know which concrete
rule produced a match, only that it did.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class RuleMatch(object):
    """One rule's explainable contribution. `contribution` is in score points (can be
    negative - item 15's "Internal-only + Low Risk -> priority azalt" case), already
    scaled by the rule itself so core/decision/explanation_engine.py can display it
    directly without re-deriving weights."""

    rule_id: str
    description: str
    contribution: float
    weight: float = 0.0
    evidence_ids: List[str] = field(default_factory=list)


class Rule(object):
    """Item 25's Rule interface."""

    rule_id: str = "R000"
    name: str = "Base Rule"

    def evaluate(self, group: Any, context: Any) -> List[RuleMatch]:
        raise NotImplementedError

    def explain(self, match: RuleMatch) -> str:
        return f"{match.description} ({'+' if match.contribution >= 0 else ''}{round(match.contribution)})"


def category_risk_scores(group: Any) -> Dict[str, int]:
    """The best `risk_score` each finding category contributed on this asset-group -
    every sub-engine (Ders 39/40/42) already computed its own 0-100 risk_score, so this
    just picks the worst one per category rather than recomputing risk from scratch."""
    return {
        "VULNERABILITY": max((match.risk_score for match in group.vulnerabilities), default=0),
        "SECRET": max((secret.risk_score for secret in group.secrets), default=0),
        "PRIVILEGE": max((indicator.risk_score for indicator in group.privilege_indicators), default=0),
    }


def risk_share(group: Any, category: str) -> float:
    """What fraction of the group's combined risk signal one category is responsible
    for - lets vulnerability_rules/secret_rules/privilege_rules divide up the risk
    dimension's weighted points (item 32's "+30 High vulnerability / +20 Exposed secret"
    style breakdown) instead of each independently claiming the full weight."""
    scores = category_risk_scores(group)
    total = sum(scores.values())
    if total <= 0:
        return 0.0
    return scores[category] / total


def evidence_ids_for(group: Any, evidence_type: str) -> List[str]:
    return [item.id for item in group.evidence if item.type == evidence_type]
