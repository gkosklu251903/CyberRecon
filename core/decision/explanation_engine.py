"""Ders 43 item 12/13/32 - Decision Explainability.

The engine never just says "Priority: HIGH" - it shows the ranked list of rule
contributions that produced that number (item 32's `decision explain D-001`), so the
decision stays auditable instead of a black box.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from models.decision import DecisionReason


class ExplanationEngine(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}
        self.enabled = self.config.get("explainability", {}).get("enabled", True)

    def reasons_from_matches(self, matches: List[Any]) -> List[DecisionReason]:
        """Converts rule matches (core/decision/rules/base.RuleMatch) into the
        DecisionReason objects a Decision actually stores, sorted by contribution so the
        biggest driver of the score is always listed first."""
        reasons = [
            DecisionReason(
                rule_id=match.rule_id,
                description=match.description,
                evidence_ids=list(match.evidence_ids),
                weight=match.weight,
                contribution=match.contribution,
            )
            for match in matches
        ]
        reasons.sort(key=lambda reason: reason.contribution, reverse=True)
        return reasons

    def summarize(self, reasons: List[DecisionReason], title: str) -> str:
        """A one-sentence `reason` (item 3's field) built from the top contributing
        reasons, e.g. "Internet-facing asset (api.example.com); Critical vulnerability
        detected (CVE-2021-23017)"."""
        if not reasons:
            return title
        top = [reason.description for reason in reasons[:3]]
        return "; ".join(top)

    def why(self, reasons: List[DecisionReason]) -> List[str]:
        """Item 32's "Why?" block - "+20 Public exposure" style lines."""
        lines = []
        for reason in reasons:
            sign = "+" if reason.contribution >= 0 else ""
            lines.append(f"{sign}{round(reason.contribution):02d} {reason.description}")
        return lines
