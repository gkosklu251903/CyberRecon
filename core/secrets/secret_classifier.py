from __future__ import annotations

import re
from typing import Any, Dict, Optional

from core.secrets.secret_masker import load_secrets_config
from models.secret import CONFIDENCE_LOW, SEVERITY_LEVELS

DEFAULT_SEVERITY_BY_TYPE = {
    "API_KEY": "CRITICAL",
    "ACCESS_TOKEN": "HIGH",
    "AUTH_TOKEN": "HIGH",
    "PASSWORD": "HIGH",
    "PRIVATE_KEY": "CRITICAL",
    "DATABASE_CREDENTIAL": "CRITICAL",
    "CONNECTION_STRING": "CRITICAL",
    "JWT": "HIGH",
    "HASH": "MEDIUM",
    "SSH_KEY": "HIGH",
    "GENERIC_SECRET": "LOW",
    "CREDENTIAL_PAIR": "HIGH",
}

_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
_HASH_LENGTH_GUESS = {32: "MD5-like", 40: "SHA-1-like", 64: "SHA-256-like", 128: "SHA-512-like"}


class SecretClassifier:
    """Ders 40 items 17/19/20: assigns a Secret's severity from its type (never its
    confidence - those stay independent per item 16/17), and guesses at a hash's likely
    algorithm from its length alone. Item 19/20's rule: never claim certainty - a 64-char
    hex string is reported as "SHA-256-like", never "This is a SHA-256 hash", and finding
    a hash never means a password was recovered."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_secrets_config()
        self.severity_by_type: Dict[str, str] = self.config.get("severity_by_type", DEFAULT_SEVERITY_BY_TYPE)
        self.downgrade_on_low: bool = self.config.get("severity_downgrade_on_low_confidence", True)

    def hash_algorithm_guess(self, value: str) -> Optional[str]:
        if not _HEX_RE.match(value):
            return None
        return _HASH_LENGTH_GUESS.get(len(value))

    def severity_for(self, secret_type: str, confidence_label: str) -> str:
        base_severity = self.severity_by_type.get(secret_type, "LOW")
        if self.downgrade_on_low and confidence_label == CONFIDENCE_LOW:
            return self._downgrade(base_severity)
        return base_severity

    def _downgrade(self, severity: str) -> str:
        if severity not in SEVERITY_LEVELS:
            return severity
        index = SEVERITY_LEVELS.index(severity)
        return SEVERITY_LEVELS[max(0, index - 1)]
