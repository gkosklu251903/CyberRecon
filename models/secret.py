from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

# Ders 40 item 2's secret type vocabulary. CREDENTIAL_PAIR isn't in the ders' bullet list
# but is needed for item 3/23's username+password correlation to carry a `type` like every
# other candidate.
API_KEY = "API_KEY"
ACCESS_TOKEN = "ACCESS_TOKEN"
AUTH_TOKEN = "AUTH_TOKEN"
PASSWORD = "PASSWORD"
PRIVATE_KEY = "PRIVATE_KEY"
DATABASE_CREDENTIAL = "DATABASE_CREDENTIAL"
CONNECTION_STRING = "CONNECTION_STRING"
JWT = "JWT"
HASH = "HASH"
SSH_KEY = "SSH_KEY"
GENERIC_SECRET = "GENERIC_SECRET"
CREDENTIAL_PAIR = "CREDENTIAL_PAIR"

SECRET_TYPES = (
    API_KEY,
    ACCESS_TOKEN,
    AUTH_TOKEN,
    PASSWORD,
    PRIVATE_KEY,
    DATABASE_CREDENTIAL,
    CONNECTION_STRING,
    JWT,
    HASH,
    SSH_KEY,
    GENERIC_SECRET,
    CREDENTIAL_PAIR,
)

# Item 11's source vocabulary - where the evidence a candidate was found in came from.
SOURCE_HTML = "html"
SOURCE_JAVASCRIPT = "javascript"
SOURCE_HTTP_RESPONSE = "http_response"
SOURCE_HEADER = "header"
SOURCE_CONFIG = "config"
SOURCE_ENVIRONMENT_FILE = "environment_file"
SOURCE_REPOSITORY = "repository"
SOURCE_LOG = "log"

# Item 28's match status vocabulary. A passive detector that never tries the credential
# against the live system can only ever honestly produce POTENTIAL/UNKNOWN/DUPLICATE/
# REDACTED - never VALID (item 28's explicit rule).
STATUS_POTENTIAL = "POTENTIAL"
STATUS_UNKNOWN = "UNKNOWN"
STATUS_DUPLICATE = "DUPLICATE"
STATUS_REDACTED = "REDACTED"

# Item 16's three-tier confidence model - independent of severity (item 17).
CONFIDENCE_LOW = "LOW"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_LEVELS = (CONFIDENCE_LOW, CONFIDENCE_MEDIUM, CONFIDENCE_HIGH)

SEVERITY_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


@dataclass
class Secret:
    """Item 4's Secret model. `masked_value` is the only representation of the actual
    value this object ever carries - the raw value lives nowhere past
    core/secrets/secret_detector.py's in-memory candidate (item 14, "Secret Never
    Logged"). `fingerprint` (item 5/15) is a hash of the raw value, letting the same
    secret found in multiple locations be recognized as one candidate without ever
    storing or re-exposing the value itself."""

    id: str
    type: str
    source: str
    location: str
    fingerprint: str
    confidence: float
    confidence_label: str
    severity: str
    masked_value: str
    status: str = STATUS_POTENTIAL
    risk_score: int = 0
    risk_level: str = "LOW"
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in SECRET_TYPES:
            raise ValueError(f"Unknown secret type: {self.type!r}")
        if self.confidence_label not in CONFIDENCE_LEVELS:
            raise ValueError(f"Unknown confidence label: {self.confidence_label!r}")
        if self.severity not in SEVERITY_LEVELS:
            raise ValueError(f"Unknown severity: {self.severity!r}")

    def to_dict(self) -> Dict[str, Any]:
        """Item 27's JSON shape - cve_id-style flattening: id/type/source/confidence/
        severity/masked_value/status at the top level, everything else in `metadata`."""
        return {
            "id": self.id,
            "type": self.type,
            "source": self.source,
            "location": self.location,
            "fingerprint": self.fingerprint,
            "confidence": round(self.confidence, 2),
            "confidence_label": self.confidence_label,
            "severity": self.severity,
            "masked_value": self.masked_value,
            "status": self.status,
            "risk_score": self.risk_score,
            "risk_level": self.risk_level,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Secret":
        """The inverse of `to_dict()` - core/secrets/secret_engine.SecretIntelligenceEngine
        hands callers a plain dict (item 27's shape), so anything downstream that needs
        the typed dataclass back (Ders 43's Decision Engine 2.0) can round-trip through
        this rather than re-deriving field defaults itself."""
        return cls(
            id=data["id"],
            type=data["type"],
            source=data.get("source", ""),
            location=data.get("location", ""),
            fingerprint=data.get("fingerprint", ""),
            confidence=data.get("confidence", 0.0),
            confidence_label=data.get("confidence_label", CONFIDENCE_LOW),
            severity=data.get("severity", "LOW"),
            masked_value=data.get("masked_value", ""),
            status=data.get("status", STATUS_POTENTIAL),
            risk_score=data.get("risk_score", 0),
            risk_level=data.get("risk_level", "LOW"),
            metadata=dict(data.get("metadata", {})),
        )


@dataclass
class Credential:
    """Item 3's Credential model - a username paired with a nearby secret-looking value
    (item 23), never a username seen alone. `secret_value` deliberately holds the same
    masked representation `Secret.masked_value` would - the raw password is never carried
    on this object either, only the field name from the ders' spec."""

    username: str
    secret_type: str
    secret_value: str
    source: str
    confidence: float
    location: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "username": self.username,
            "secret_type": self.secret_type,
            "secret_value": self.secret_value,
            "source": self.source,
            "confidence": round(self.confidence, 2),
            "location": self.location,
        }
