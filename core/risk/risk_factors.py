from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.confidence_engine import ConfidenceEngine
from models.risk_factor import RiskFactor

RISK_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "risk.yaml"

# finding.category -> a natural-language phrase for the asset-criticality bullet (Ders 31
# item 9's "+ Authentication-related finding" style explanation lines).
CATEGORY_PHRASES = {
    "AuthSession": "Authentication-related finding",
    "API": "API-related finding",
    "SecretDiscovery": "Exposed secret/credential finding",
    "Service": "Exposed network service finding",
    "CMS": "CMS-related finding",
    "Network": "Network/TLS-related finding",
    "Header": "HTTP header finding",
    "Content": "Content-discovery finding",
    "WebAnalysis": "Web-analysis finding",
    "TechFingerprint": "Technology-fingerprint finding",
    "RuleEngine": "Correlated rule-engine finding",
}

EXPOSURE_LABELS = {
    "INTERNET": "Internet-facing asset",
    "INTERNAL": "Internal-only exposure",
    "UNKNOWN": "Unknown exposure context",
}


def load_risk_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/risk.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults instead of
    crashing - same resilience philosophy as core/rule_engine.py's YAML loading."""
    resolved_path = path or RISK_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def classify_exposure(network_report: Dict[str, Any], threat_intel_report: Dict[str, Any]) -> str:
    """INTERNET/INTERNAL/UNKNOWN (Ders 31 item 7), grounded in data the scan already
    collected: Ders 27's IPProvider already flags an RFC1918/reserved address as
    "Private/Reserved". No IP resolved at all -> UNKNOWN, the honest "we don't know"
    answer rather than assuming either direction."""
    ip_addresses = network_report.get("ip_addresses") or []
    if not ip_addresses:
        return "UNKNOWN"

    hosting_by_ip = {
        entry.get("address"): entry.get("hosting_type") for entry in threat_intel_report.get("ip", []) or []
    }
    if all(hosting_by_ip.get(address) == "Private/Reserved" for address in ip_addresses):
        return "INTERNAL"
    return "INTERNET"


class RiskFactorCalculator:
    """Computes each individual weighted RiskFactor for one finding (Ders 31 items 1/2/
    5/6/7) - pure arithmetic, no correlation logic (that's FindingCorrelationEngine's
    job)."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_risk_config()
        self.weights = self.config.get("weights", {})
        self.severity_points = self.config.get("severity_points", {})
        self.exposure_points = self.config.get("exposure_points", {})
        self.asset_criticality = self.config.get("asset_criticality", {})
        self.asset_criticality_points = self.config.get("asset_criticality_points", {})
        self.confidence_engine = ConfidenceEngine()

    def severity_factor(self, finding: Dict[str, Any]) -> RiskFactor:
        severity = finding.get("severity") or "Medium"
        max_points = self.weights.get("severity", 30)
        points = min(max_points, self.severity_points.get(severity, self.severity_points.get("Medium", 0)))
        return RiskFactor(name="severity", label=f"{severity} severity", points=points, max_points=max_points)

    def confidence_factor(self, finding: Dict[str, Any]) -> RiskFactor:
        confidence = finding.get("confidence")
        confidence = 70 if confidence is None else confidence
        max_points = self.weights.get("confidence", 20)
        points = round(max_points * (confidence / 100))
        label = f"{self.confidence_engine.label_for_score(confidence)} confidence"
        return RiskFactor(name="confidence", label=label, points=points, max_points=max_points)

    def exposure_factor(self, exposure: str) -> RiskFactor:
        max_points = self.weights.get("exposure", 15)
        points = min(max_points, self.exposure_points.get(exposure, self.exposure_points.get("UNKNOWN", 0)))
        label = EXPOSURE_LABELS.get(exposure, EXPOSURE_LABELS["UNKNOWN"])
        return RiskFactor(name="exposure", label=label, points=points, max_points=max_points)

    def asset_criticality_factor(self, finding: Dict[str, Any]) -> RiskFactor:
        category = finding.get("category") or ""
        tier = self.asset_criticality.get(category, "MEDIUM")
        max_points = self.weights.get("asset_criticality", 15)
        points = min(max_points, self.asset_criticality_points.get(tier, 0))
        label = CATEGORY_PHRASES.get(category, f"{tier.title()}-criticality finding")
        return RiskFactor(name="asset_criticality", label=label, points=points, max_points=max_points)

    def correlation_factor(self, points: int, reasons: List[str]) -> RiskFactor:
        max_points = self.weights.get("correlation", 20)
        points = min(max_points, points)
        if reasons:
            label = f"Correlated with {reasons[0]}"
        else:
            label = "No correlated findings"
        return RiskFactor(name="correlation", label=label, points=points, max_points=max_points)
