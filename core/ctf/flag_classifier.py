from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.ctf.evidence_manager import load_ctf_config
from core.ctf.flag_detector import RawFlagCandidate
from core.secrets.secret_fingerprint import compute as compute_fingerprint
from models.evidence import CONFIDENCE_HIGH, CONFIDENCE_LOW, CONFIDENCE_MEDIUM
from models.flag_evidence import FlagEvidence

DEFAULT_SCORES = {"bracketed": 0.95, "loose": 0.55}
DEFAULT_BANDS = [
    {"min": 0.75, "label": CONFIDENCE_HIGH},
    {"min": 0.45, "label": CONFIDENCE_MEDIUM},
    {"min": 0.0, "label": CONFIDENCE_LOW},
]
DEFAULT_VISIBLE_PREFIX = 4
DEFAULT_VISIBLE_SUFFIX = 4
REDACTED = "********"

_BRACKETED_RE = re.compile(r"^([A-Za-z0-9_]+)\{(.*)\}$", re.DOTALL)


class FlagClassifier:
    """Ders 41 item 9's confidence model - a bracketed `FLAG{...}`/`CTF{...}`/`HTB{...}`
    match is HIGH confidence (item 8's example), a loose `flag=...` assignment with no
    braces is only MEDIUM (item 9's example) - and item 7's masking, format-aware the
    same way core/secrets/secret_masker.py is for secrets: brace structure survives,
    the content between the braces does not."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_ctf_config()
        flags_config = self.config.get("flags", {})
        confidence_config = flags_config.get("confidence", {})
        self.scores: Dict[str, float] = {
            "bracketed": confidence_config.get("bracketed_pattern", DEFAULT_SCORES["bracketed"]),
            "loose": confidence_config.get("loose_pattern", DEFAULT_SCORES["loose"]),
        }
        self.bands: List[Dict[str, Any]] = confidence_config.get("confidence_bands", DEFAULT_BANDS)

        masking_config = flags_config.get("masking", {})
        self.masking_enabled: bool = masking_config.get("enabled", True)
        self.visible_prefix: int = masking_config.get("visible_prefix", DEFAULT_VISIBLE_PREFIX)
        self.visible_suffix: int = masking_config.get("visible_suffix", DEFAULT_VISIBLE_SUFFIX)
        self.fingerprint_algorithm: str = self.config.get("evidence", {}).get(
            "fingerprint_algorithm", "sha256"
        )

    def build_flag_evidence(
        self, target: str, candidates: List[RawFlagCandidate], asset: Optional[str] = None
    ) -> List[FlagEvidence]:
        """Item 8's FlagEvidence model, built straight off the detector's raw candidates -
        masked (item 7), fingerprinted (so the same flag string found twice fingerprints
        identically, the same dedup idea Ders 40's secrets already use), and always
        `status=POTENTIAL` (item 5 - never asserted to be the real, active flag)."""
        timestamp = datetime.now(timezone.utc).isoformat()
        results: List[FlagEvidence] = []
        for index, candidate in enumerate(candidates, start=1):
            confidence = self.confidence_for(candidate.pattern_name)
            results.append(
                FlagEvidence(
                    id=f"F-{index:03d}",
                    target=target,
                    asset=asset or target,
                    source=candidate.source,
                    location=candidate.location,
                    pattern=candidate.pattern_name,
                    confidence=confidence,
                    confidence_label=self.label_for(confidence),
                    masked_value=self.mask(candidate.value),
                    fingerprint=compute_fingerprint(candidate.value, self.fingerprint_algorithm),
                    timestamp=timestamp,
                )
            )
        return results

    def confidence_for(self, pattern_name: str) -> float:
        return self.scores.get(pattern_name, DEFAULT_SCORES["loose"])

    def label_for(self, confidence: float) -> str:
        for band in self.bands:
            if confidence >= band["min"]:
                return band["label"]
        return self.bands[-1]["label"]

    def mask(self, value: str) -> str:
        if not self.masking_enabled:
            return REDACTED

        match = _BRACKETED_RE.match(value)
        if match:
            prefix_name, inner = match.group(1), match.group(2)
            return f"{prefix_name}{{{self._mask_inner(inner)}}}"

        return self._mask_inner(value)

    def _mask_inner(self, value: str) -> str:
        visible_span = self.visible_prefix + self.visible_suffix
        if len(value) <= visible_span:
            return "..." if value else ""
        return f"{value[: self.visible_prefix]}...{value[-self.visible_suffix :]}"
