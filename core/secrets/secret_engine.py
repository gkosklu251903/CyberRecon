from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from core.secrets.confidence_engine import ConfidenceEngine
from core.secrets.secret_classifier import SecretClassifier
from core.secrets.secret_deduplicator import SecretDeduplicator
from core.secrets.secret_detector import SecretDetector
from core.secrets.secret_fingerprint import compute as compute_fingerprint
from core.secrets.secret_masker import SecretMasker, load_secrets_config
from models.attack_surface import WEB_APP, AttackSurface
from models.secret import HASH, Credential, Secret

DEFAULT_RISK_WEIGHTS = {"severity": 35, "confidence": 25, "exposure": 20, "criticality": 20}
DEFAULT_RISK_BANDS = [
    {"min": 80, "priority": "CRITICAL"},
    {"min": 60, "priority": "HIGH"},
    {"min": 35, "priority": "MEDIUM"},
    {"min": 0, "priority": "LOW"},
]
SEVERITY_SCORE = {"LOW": 25, "MEDIUM": 50, "HIGH": 75, "CRITICAL": 100}
DEFAULT_MINIMUM_CONFIDENCE = 0.30
DEFAULT_FINGERPRINT_ALGORITHM = "sha256"
# The scanned site is inherently internet-facing even with no Ders 38 AttackSurface
# available (e.g. a standalone `secrets` run) - EXTERNAL (80), not a fabricated "safe"
# default, matching core/risk/risk_factors.classify_exposure's own UNKNOWN-leans-cautious
# philosophy.
DEFAULT_EXPOSURE = 80
DEFAULT_CRITICALITY = 50

# Fully-shaped placeholder used when modules.secret_intelligence is disabled - matches
# scanners/secret_discovery.EMPTY_SECRET_DISCOVERY_REPORT's role for the legacy module.
EMPTY_SECRET_INTELLIGENCE_REPORT: Dict[str, Any] = {
    "secrets": [],
    "credentials": [],
    "summary": {
        "total_candidates": 0,
        "by_type": {},
        "high_confidence": 0,
        "medium_confidence": 0,
        "low_confidence": 0,
    },
    "duplicate_count": 0,
}


class SecretIntelligenceEngine:
    """Ders 40's top-level orchestrator: Evidence -> Detector -> Classifier -> Confidence
    -> Masker -> Fingerprint -> Deduplicator -> (once Ders 38's asset context exists)
    Risk Correlation. Split into two phases on purpose: `detect()` needs the raw HTML/JS/
    header evidence that only exists during the scan itself; `correlate_risk()` runs
    afterward once the AttackSurface is built, the same separation
    core/vulnerability/vulnerability_engine.py already uses for its own risk scoring."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        detector: Optional[SecretDetector] = None,
        classifier: Optional[SecretClassifier] = None,
        confidence_engine: Optional[ConfidenceEngine] = None,
        masker: Optional[SecretMasker] = None,
        deduplicator: Optional[SecretDeduplicator] = None,
    ) -> None:
        self.config = config if config is not None else load_secrets_config()
        self.enabled: bool = self.config.get("enabled", True)
        self.detector = detector or SecretDetector(self.config)
        self.classifier = classifier or SecretClassifier(self.config)
        self.confidence_engine = confidence_engine or ConfidenceEngine(self.config)
        self.masker = masker or SecretMasker(self.config)
        self.deduplicator = deduplicator or SecretDeduplicator()

        self.minimum_confidence: float = self.config.get("confidence", {}).get(
            "minimum", DEFAULT_MINIMUM_CONFIDENCE
        )
        self.fingerprint_algorithm: str = self.config.get("fingerprint", {}).get(
            "algorithm", DEFAULT_FINGERPRINT_ALGORITHM
        )
        self.risk_weights: Dict[str, int] = self.config.get("risk_weights", DEFAULT_RISK_WEIGHTS)
        self.risk_bands: List[Dict[str, Any]] = self.config.get("risk_bands", DEFAULT_RISK_BANDS)

    def detect(self, evidence: Dict[str, Any]) -> Dict[str, Any]:
        """Item 7's full evidence -> ... -> dedupe pipeline. Returns a JSON-safe dict
        (every value already masked) ready to store as a scan's own report section -
        nothing downstream of this method ever sees a raw secret value again (item 14)."""
        if not self.enabled:
            return {"secrets": [], "credentials": [], "summary": self._empty_summary(), "duplicate_count": 0}

        raw_candidates, raw_credentials = self.detector.detect(evidence)

        secrets: List[Secret] = []
        for index, candidate in enumerate(raw_candidates, start=1):
            confidence = self.confidence_engine.score(
                self.detector.strength_for(candidate.strength_tier),
                candidate.has_context_boost,
                candidate.entropy_score,
                candidate.source,
            )
            if confidence < self.minimum_confidence:
                continue

            confidence_label = self.confidence_engine.label_for(confidence)
            severity = self.classifier.severity_for(candidate.type, confidence_label)
            metadata: Dict[str, Any] = {"entropy": round(candidate.entropy_score, 2)}
            if candidate.type == HASH:
                hash_guess = self.classifier.hash_algorithm_guess(candidate.value)
                if hash_guess:
                    metadata["hash_algorithm_guess"] = hash_guess

            secrets.append(
                Secret(
                    id=f"S-{index:03d}",
                    type=candidate.type,
                    source=candidate.source,
                    location=candidate.location,
                    fingerprint=compute_fingerprint(candidate.value, self.fingerprint_algorithm),
                    confidence=confidence,
                    confidence_label=confidence_label,
                    severity=severity,
                    masked_value=self.masker.mask(candidate.value, candidate.type),
                    metadata=metadata,
                )
            )

        deduped, duplicate_count = self.deduplicator.deduplicate(secrets)

        credentials: List[Credential] = []
        for raw_credential in raw_credentials:
            confidence = self.confidence_engine.score(
                self.detector.strength_for("structural"), True, 0.0, raw_credential.source
            )
            credentials.append(
                Credential(
                    username=raw_credential.username,
                    secret_type=raw_credential.secret_type,
                    secret_value=self.masker.mask(raw_credential.password_value, raw_credential.secret_type),
                    source=raw_credential.source,
                    confidence=confidence,
                    location=raw_credential.location,
                )
            )

        return {
            "secrets": [secret.to_dict() for secret in deduped],
            "credentials": [credential.to_dict() for credential in credentials],
            "summary": self._summary(deduped),
            "duplicate_count": duplicate_count,
        }

    def correlate_risk(
        self, secret_intelligence: Dict[str, Any], attack_surface: Optional[AttackSurface] = None
    ) -> Dict[str, Any]:
        """Item 18/19: combines each secret's own Severity + Confidence with the scanned
        asset's Exposure/Criticality (Ders 38) into one operational risk score - a
        CRITICAL secret on a high-exposure production asset outranks the identical secret
        on a low-exposure, low-criticality one."""
        exposure, criticality = self._surface_context(attack_surface)

        updated_secrets = []
        for entry in secret_intelligence.get("secrets", []):
            risk_score, risk_level = self._score_risk(
                entry["severity"], entry["confidence"], exposure, criticality
            )
            updated_secrets.append({**entry, "risk_score": risk_score, "risk_level": risk_level})

        return {**secret_intelligence, "secrets": updated_secrets}

    def _surface_context(self, attack_surface: Optional[AttackSurface]) -> Tuple[int, int]:
        if attack_surface is None:
            return DEFAULT_EXPOSURE, DEFAULT_CRITICALITY
        web_app = next((asset for asset in attack_surface.assets if asset.type == WEB_APP), None)
        if web_app is None:
            return DEFAULT_EXPOSURE, DEFAULT_CRITICALITY
        return web_app.exposure, web_app.criticality

    def _score_risk(
        self, severity: str, confidence: float, exposure: int, criticality: int
    ) -> Tuple[int, str]:
        total = (
            self.risk_weights.get("severity", 0) * (SEVERITY_SCORE.get(severity, 0) / 100)
            + self.risk_weights.get("confidence", 0) * confidence
            + self.risk_weights.get("exposure", 0) * (exposure / 100)
            + self.risk_weights.get("criticality", 0) * (criticality / 100)
        )
        risk_score = min(100, round(total))
        for band in self.risk_bands:
            if risk_score >= band["min"]:
                return risk_score, band["priority"]
        return risk_score, self.risk_bands[-1]["priority"]

    def _summary(self, secrets: List[Secret]) -> Dict[str, Any]:
        """Item 25's "Secret Intelligence" report section counts."""
        type_counts: Dict[str, int] = {}
        confidence_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for secret in secrets:
            type_counts[secret.type] = type_counts.get(secret.type, 0) + 1
            confidence_counts[secret.confidence_label] = confidence_counts.get(secret.confidence_label, 0) + 1

        return {
            "total_candidates": len(secrets),
            "by_type": type_counts,
            "high_confidence": confidence_counts["HIGH"],
            "medium_confidence": confidence_counts["MEDIUM"],
            "low_confidence": confidence_counts["LOW"],
        }

    def _empty_summary(self) -> Dict[str, Any]:
        return {
            "total_candidates": 0,
            "by_type": {},
            "high_confidence": 0,
            "medium_confidence": 0,
            "low_confidence": 0,
        }
