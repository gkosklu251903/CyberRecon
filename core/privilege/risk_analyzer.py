from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.mitre_mapper import MitreMapper
from core.privilege.permission_analyzer import load_privilege_config
from models.privilege_indicator import MitreTechniqueRef

DEFAULT_RISK_WEIGHTS = {"severity": 35, "confidence": 25, "criticality": 20, "exposure": 20}
DEFAULT_RISK_BANDS = [
    {"min": 80, "priority": "CRITICAL"},
    {"min": 60, "priority": "HIGH"},
    {"min": 35, "priority": "MEDIUM"},
    {"min": 0, "priority": "LOW"},
]
SEVERITY_SCORE = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 100}
DEFAULT_EXPOSURE = 60
DEFAULT_CRITICALITY = 60

# Item 20's category -> MITRE technique mapping, resolved from the category the evidence
# actually matched (item 20's explicit rule: never attach a technique at random). Each
# category maps to the technique(s) it most directly demonstrates; a category the
# technique only partially explains (a suspicious GROUP membership could enable several
# different follow-on techniques) gets a lower per-mapping confidence than a category the
# technique describes almost by definition (SUDO -> T1548.003).
CATEGORY_MITRE_MAP: Dict[str, List[Tuple[str, str]]] = {
    "SUDO": [("T1548.003", "HIGH")],
    "SUID": [("T1548.001", "HIGH")],
    "CAPABILITY": [("T1548.001", "MEDIUM")],
    "SERVICE": [("T1543.003", "HIGH"), ("T1574.010", "MEDIUM")],
    "SCHEDULED_TASK": [("T1053.005", "HIGH")],
    "CRON": [("T1053.003", "HIGH")],
    "GROUP": [("T1078", "MEDIUM")],
    "CREDENTIAL": [("T1552", "MEDIUM")],
    "PERMISSION": [("T1574.010", "MEDIUM")],
    "FILESYSTEM": [("T1574.010", "LOW")],
    "CONFIGURATION": [("T1574.010", "LOW")],
}


class RiskAnalyzer:
    """Ders 42 item 19/20: Risk = Indicator Severity + Confidence + Asset Criticality +
    Exposure, weighted so the four add up to 100 - the same combination formula
    core/vulnerability/vulnerability_engine.py and core/secrets/secret_engine.py already
    use for their own risk correlation. Also resolves each indicator's MITRE ATT&CK
    technique(s) from the local database (data/mitre/techniques.yaml) rather than a
    second hand-maintained copy of technique names/tactics."""

    def __init__(
        self, config: Optional[Dict[str, Any]] = None, mitre_mapper: Optional[MitreMapper] = None
    ) -> None:
        self.config = config if config is not None else load_privilege_config()
        self.mitre_mapper = mitre_mapper or MitreMapper()
        self.mitre_enabled: bool = self.config.get("mitre", {}).get("enabled", True)

        risk_config = self.config.get("risk", {})
        self.weights: Dict[str, int] = risk_config.get("weights", DEFAULT_RISK_WEIGHTS)
        self.bands: List[Dict[str, Any]] = risk_config.get("bands", DEFAULT_RISK_BANDS)
        self.default_exposure: int = risk_config.get("default_exposure", DEFAULT_EXPOSURE)
        self.default_criticality: int = risk_config.get("default_criticality", DEFAULT_CRITICALITY)
        self.minimum_confidence: float = risk_config.get("minimum_confidence", 0.60)

    def score(
        self,
        severity: str,
        confidence: float,
        criticality: Optional[int] = None,
        exposure: Optional[int] = None,
    ) -> Tuple[int, str]:
        criticality = self.default_criticality if criticality is None else criticality
        exposure = self.default_exposure if exposure is None else exposure

        total = (
            self.weights.get("severity", 0) * (SEVERITY_SCORE.get(severity, 0) / 100)
            + self.weights.get("confidence", 0) * confidence
            + self.weights.get("criticality", 0) * (criticality / 100)
            + self.weights.get("exposure", 0) * (exposure / 100)
        )
        risk_score = min(100, round(total))
        for band in self.bands:
            if risk_score >= band["min"]:
                return risk_score, band["priority"]
        return risk_score, self.bands[-1]["priority"]

    def mitre_for(self, category: str) -> List[MitreTechniqueRef]:
        if not self.mitre_enabled:
            return []
        refs: List[MitreTechniqueRef] = []
        for technique_id, mapping_confidence in CATEGORY_MITRE_MAP.get(category, []):
            technique = self.mitre_mapper.get(technique_id)
            if technique is None:
                continue
            refs.append(
                MitreTechniqueRef(
                    id=technique.id,
                    name=technique.name,
                    tactic=technique.tactic,
                    confidence=mapping_confidence,
                )
            )
        return refs
