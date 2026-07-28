from __future__ import annotations

from typing import Any, Dict, List

from bs4 import Comment

from risk.scoring import Scoring

HIGH_SEVERITY_KEYWORDS = {"password", "secret", "api_key", "apikey", "token", "credential", "private key"}
MEDIUM_SEVERITY_KEYWORDS = {
    "todo",
    "fixme",
    "debug",
    "staging",
    "internal",
    "backup",
    "deprecated",
    "temporary",
    "hack",
    "bug",
}


class HTMLCommentAnalyzer:
    """Extracts HTML comments and flags ones that leak internal information."""

    def analyze(self, soup) -> Dict[str, Any]:
        comments: List[Dict[str, Any]] = []
        findings: List[Dict[str, Any]] = []

        for node in soup.find_all(string=lambda text: isinstance(text, Comment)):
            text = str(node).strip()
            if not text:
                continue
            lowered = text.lower()
            matched_high = sorted(kw for kw in HIGH_SEVERITY_KEYWORDS if kw in lowered)
            matched_medium = sorted(kw for kw in MEDIUM_SEVERITY_KEYWORDS if kw in lowered)
            keywords = matched_high + matched_medium

            comments.append({"text": text[:500], "flagged": bool(keywords), "keywords": keywords})

            if matched_high:
                findings.append(
                    {
                        "type": "sensitive_html_comment",
                        "title": "HTML comment may leak sensitive information",
                        "description": f"Comment contains suspicious keyword(s): {', '.join(matched_high)}.",
                        "severity": "Medium",
                        "risk_score": Scoring.severity_to_score("Medium"),
                        "recommendation": "Remove comments referencing credentials or secrets before deploying.",
                        "category": "HTMLComment",
                        "confidence": 70,
                        "metadata": {"text": text[:500], "keywords": matched_high},
                    }
                )
            elif matched_medium:
                findings.append(
                    {
                        "type": "internal_html_comment",
                        "title": "HTML comment may leak internal/debug information",
                        "description": f"Comment contains keyword(s): {', '.join(matched_medium)}.",
                        "severity": "Low",
                        "risk_score": Scoring.severity_to_score("Low"),
                        "recommendation": "Strip developer/debug comments from production HTML.",
                        "category": "HTMLComment",
                        "confidence": 60,
                        "metadata": {"text": text[:500], "keywords": matched_medium},
                    }
                )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "comments": comments,
            "flagged_count": sum(1 for c in comments if c["flagged"]),
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }
