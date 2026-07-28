from __future__ import annotations

from typing import Any, Dict
from urllib.parse import urljoin

from risk.scoring import Scoring


class GitExposureDetector:
    """Checks for an exposed .git directory.

    Deliberately conservative: this only flags a *possible* configuration issue
    worth investigating manually — it does not attempt to clone or dump the
    repository.
    """

    def __init__(self, client) -> None:
        self.client = client

    def analyze(self, base_url: str) -> Dict[str, Any]:
        head_url = urljoin(base_url, "/.git/HEAD")
        config_url = urljoin(base_url, "/.git/config")

        head = self._probe(head_url)
        config = self._probe(config_url)

        head_confirms_git = head["accessible"] and (head["body_preview"] or "").startswith("ref:")
        exposed = head["accessible"] or config["accessible"]

        findings = []
        if exposed:
            confidence = 90 if head_confirms_git else 60
            findings.append(
                {
                    "type": "git_exposure",
                    "title": "Possible Git repository exposure (configuration issue)",
                    "description": (
                        "/.git/HEAD or /.git/config is accessible, which may indicate the .git "
                        "directory was deployed alongside the application. Investigate manually "
                        "before assuming source code or history is downloadable."
                    ),
                    "severity": "Critical",
                    "risk_score": Scoring.severity_to_score("Critical"),
                    "recommendation": "Block web access to .git/ (deny in server config) and verify "
                    "deployments exclude version-control directories.",
                    "category": "GitExposure",
                    "confidence": confidence,
                    "metadata": {"head_url": head_url, "config_url": config_url},
                }
            )

        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "exposed": exposed,
            "head": head,
            "config": config,
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _probe(self, url: str) -> Dict[str, Any]:
        try:
            response, _ = self.client.get(url)
        except Exception:
            return {"url": url, "status_code": None, "accessible": False, "body_preview": None}
        accessible = response.status_code == 200
        preview = response.text[:100] if accessible else None
        return {
            "url": url,
            "status_code": response.status_code,
            "accessible": accessible,
            "body_preview": preview,
        }
