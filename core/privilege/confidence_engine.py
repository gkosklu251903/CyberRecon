from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.privilege.permission_analyzer import load_privilege_config
from models.privilege_indicator import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM

DEFAULT_SCORES = {
    "direct_evidence_and_known_risk": 0.90,
    "direct_evidence_only": 0.65,
    "inferred_evidence": 0.35,
}
DEFAULT_BANDS = [
    {"min": 0.75, "label": CONFIDENCE_HIGH},
    {"min": 0.45, "label": CONFIDENCE_MEDIUM},
    {"min": 0.0, "label": CONFIDENCE_LOW},
]


class ConfidenceEngine:
    """Ders 42 item 17's three-tier confidence model: direct permission evidence (an
    owner/mode/ACL CyberRecon actually observed, not guessed) matched against a known
    risky configuration (a GTFOBins-style binary, a full-access sudo rule, ...) is HIGH;
    direct evidence alone with nothing risky matched is MEDIUM; anything only inferred
    (no direct evidence at all) is LOW - "Potentially interesting file" territory."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_privilege_config()
        confidence_config = self.config.get("confidence", {})
        self.direct_and_known_risk: float = confidence_config.get(
            "direct_evidence_and_known_risk", DEFAULT_SCORES["direct_evidence_and_known_risk"]
        )
        self.direct_only: float = confidence_config.get(
            "direct_evidence_only", DEFAULT_SCORES["direct_evidence_only"]
        )
        self.inferred: float = confidence_config.get("inferred_evidence", DEFAULT_SCORES["inferred_evidence"])
        self.bands: List[Dict[str, Any]] = confidence_config.get("confidence_bands", DEFAULT_BANDS)

    def score(self, is_direct_evidence: bool, matched_known_risk: bool) -> float:
        if is_direct_evidence and matched_known_risk:
            return self.direct_and_known_risk
        if is_direct_evidence:
            return self.direct_only
        return self.inferred

    def label_for(self, confidence: float) -> str:
        for band in self.bands:
            if confidence >= band["min"]:
                return band["label"]
        return self.bands[-1]["label"]
