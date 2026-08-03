"""Ders 43 item 20/21 - the Action Planner.

Turns a Decision's category into a *safe analysis* recommendation - never an exploit
step (item 20's explicit boundary). "Review exposed web application" becomes "run
Technology Analysis, Endpoint Enumeration, Security Header Analysis", not "attempt SQL
injection on /login".
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from models.decision import (
    ACTION_ANALYZE_HEADERS,
    ACTION_ANALYZE_TECHNOLOGY,
    ACTION_COLLECT_EVIDENCE,
    ACTION_ENUMERATE_SERVICE,
    ACTION_ENUMERATE_WEB,
    ACTION_MANUAL_REVIEW,
    ACTION_REVIEW_PRIVILEGE,
    ACTION_REVIEW_SECRET,
    ACTION_REVIEW_VULNERABILITY,
    ACTION_RUN_RECON,
    CATEGORY_CONFIGURATION,
    CATEGORY_CREDENTIAL,
    CATEGORY_ENUMERATION,
    CATEGORY_EVIDENCE,
    CATEGORY_MANUAL_REVIEW,
    CATEGORY_PRIVILEGE,
    CATEGORY_RECON,
    CATEGORY_SECRET,
    CATEGORY_VULNERABILITY,
    CATEGORY_WEB_ANALYSIS,
)

# Item 20's worked example - a WEB_ANALYSIS decision recommends a small bundle of safe
# analyses, not one single step.
_DETAIL_BY_ACTION: Dict[str, str] = {
    ACTION_RUN_RECON: "Run: Reconnaissance (port/service discovery).",
    ACTION_ENUMERATE_SERVICE: "Run: Service Enumeration.",
    ACTION_ENUMERATE_WEB: "Run: Technology Analysis, Endpoint Enumeration, Security Header Analysis.",
    ACTION_ANALYZE_HEADERS: "Run: Security Header Analysis.",
    ACTION_ANALYZE_TECHNOLOGY: "Run: Technology Analysis.",
    ACTION_REVIEW_SECRET: "Review the exposed secret evidence and rotate/revoke if confirmed.",
    ACTION_REVIEW_VULNERABILITY: "Review the vulnerability match and confirm applicability before any further action.",
    ACTION_REVIEW_PRIVILEGE: "Review the privilege escalation indicator and its supporting evidence.",
    ACTION_COLLECT_EVIDENCE: "Collect additional evidence for this asset before deciding next steps.",
    ACTION_MANUAL_REVIEW: "Manual review recommended - no automated next step applies.",
}

_ACTION_BY_CATEGORY: Dict[str, str] = {
    CATEGORY_VULNERABILITY: ACTION_REVIEW_VULNERABILITY,
    CATEGORY_SECRET: ACTION_REVIEW_SECRET,
    CATEGORY_CREDENTIAL: ACTION_REVIEW_SECRET,
    CATEGORY_PRIVILEGE: ACTION_REVIEW_PRIVILEGE,
    CATEGORY_WEB_ANALYSIS: ACTION_ENUMERATE_WEB,
    CATEGORY_ENUMERATION: ACTION_ENUMERATE_SERVICE,
    CATEGORY_RECON: ACTION_RUN_RECON,
    CATEGORY_CONFIGURATION: ACTION_MANUAL_REVIEW,
    CATEGORY_EVIDENCE: ACTION_COLLECT_EVIDENCE,
    CATEGORY_MANUAL_REVIEW: ACTION_MANUAL_REVIEW,
}


class ActionPlanner(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config or {}

    def plan(self, category: str) -> Tuple[str, str]:
        action = _ACTION_BY_CATEGORY.get(category, ACTION_MANUAL_REVIEW)
        detail = _DETAIL_BY_ACTION.get(action, _DETAIL_BY_ACTION[ACTION_MANUAL_REVIEW])
        return action, detail

    def next_actions(self, decisions: List[Any], limit: int = 5) -> List[str]:
        """Item 33's `decision next` output - a short, ranked list built from the
        already-sorted (highest score first) Decision list."""
        lines = []
        for decision in decisions[:limit]:
            lines.append(f"Review {decision.id}: {decision.title}")
        return lines
