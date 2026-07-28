from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from risk.scoring import Scoring

# Purely passive: only ever reads the HTML already returned by a normal GET request.
# No SQLi-style payloads or probes are ever sent to try to trigger a database error.
DB_ERROR_SIGNATURES: Dict[str, List[str]] = {
    "MySQL": [
        r"you have an error in your sql syntax",
        r"mysql_fetch_array\(\)",
        r"mysqli_[a-z_]+\(\)",
        r"warning: mysql",
    ],
    "PostgreSQL": [
        r"postgresql query failed",
        r"pg_query\(\)\s*\[",
        r"unterminated quoted string.*postgresql",
    ],
    "Microsoft SQL Server": [
        r"unclosed quotation mark",
        r"microsoft sql server",
        r"odbc sql server driver",
        r"system\.data\.sqlclient",
    ],
    "SQLite": [
        r"sqlite3?::",
        r"sqlite_query\(\)",
        r"sqlite error",
    ],
}

# Low-confidence "if this stack is common, this DB is a common default" correlation -
# never presented with the same confidence as an actual leaked error message.
STACK_DB_HINTS: Dict[str, str] = {
    "WordPress": "MySQL",
    "Joomla": "MySQL",
    "Drupal": "MySQL",
    "Magento": "MySQL",
    "PrestaShop": "MySQL",
    "OpenCart": "MySQL",
    "TYPO3": "MySQL",
    "Ghost": "MySQL",
    "Laravel": "MySQL",
    "Django": "PostgreSQL",
    "Ruby on Rails": "PostgreSQL",
    "ASP.NET Core": "Microsoft SQL Server",
    "Spring Boot": "MySQL",
}


class DatabaseFingerprint:
    """Looks for indirect, passive database hints - leaked error text, or a low-confidence
    guess correlated with the detected CMS/backend framework. Never touches the database."""

    def analyze(self, html: str, cms_name: Optional[str], backend_name: Optional[str]) -> Dict[str, Any]:
        matches = self._match_error_signatures(html)
        inferred = None
        if not matches:
            inferred = STACK_DB_HINTS.get(cms_name or "") or STACK_DB_HINTS.get(backend_name or "")

        findings = [
            {
                "type": "database_error_disclosure",
                "title": f"Database error message leaked ({db_name})",
                "description": f"The page content contains a {db_name} error signature, which can "
                "reveal query structure and aid SQL injection attempts.",
                "severity": "High",
                "risk_score": Scoring.severity_to_score("High"),
                "recommendation": "Disable verbose database error output in production; log errors "
                "server-side instead.",
                "category": "Database",
                "confidence": 85,
                "metadata": {"database": db_name},
            }
            for db_name in matches
        ]
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected_from_errors": matches,
            "inferred": inferred,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _match_error_signatures(self, html: str) -> List[str]:
        lowered = html.lower()
        matched: List[str] = []
        for db_name, patterns in DB_ERROR_SIGNATURES.items():
            if any(re.search(pattern, lowered, re.IGNORECASE) for pattern in patterns):
                matched.append(db_name)
        return matched
