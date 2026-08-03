from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.secrets.secret_masker import load_secrets_config
from models.secret import (
    ACCESS_TOKEN,
    API_KEY,
    AUTH_TOKEN,
    CONNECTION_STRING,
    DATABASE_CREDENTIAL,
    GENERIC_SECRET,
    HASH,
    JWT,
    PASSWORD,
    PRIVATE_KEY,
    SOURCE_CONFIG,
    SOURCE_ENVIRONMENT_FILE,
    SOURCE_HEADER,
    SOURCE_HTML,
    SOURCE_JAVASCRIPT,
    SSH_KEY,
)

DEFAULT_CONTEXT_KEYWORDS = [
    "authorization",
    "bearer",
    "api_key",
    "secret",
    "token",
    "password",
    "credentials",
    ".env",
    "config",
]
DEFAULT_STRENGTH_SCORES = {"specific": 0.85, "structural": 0.70, "generic": 0.35}
DEFAULT_MAX_JS_FILES = 15

# Placeholder/example values that look like a secret but obviously aren't one (item 8's
# "not every key=value is a secret" concern) - same defensive list philosophy
# analyzers/secret_scanner.py already uses.
PLACEHOLDER_VALUES = {
    "xxxxxxxx",
    "changeme",
    "example",
    "your_api_key",
    "your_api_key_here",
    "replace_me",
    "insert_key_here",
    "<key>",
    "****",
    "null",
    "none",
    "undefined",
    "true",
    "false",
    "",
}

_PASSWORD_PATTERN = re.compile(r"(?i)\b(?:password|passwd|pwd)[\"']?\s*[:=]\s*[\"']?([^\s\"';,]{4,64})[\"']?")

# Item 7/8's Pattern Detection - a name/type/tier per pattern, tried in this order so a
# span already claimed by a specific pattern (AWS/Slack/Stripe/JWT/private key/...) is
# never re-captured by a weaker generic `key=value` pattern lower in the list.
SECRET_PATTERNS: List[Dict[str, Any]] = [
    {
        "name": "AWS Access Key ID",
        "type": API_KEY,
        "tier": "specific",
        "pattern": re.compile(r"AKIA[0-9A-Z]{16}"),
    },
    {
        "name": "AWS Secret Access Key",
        "type": API_KEY,
        "tier": "specific",
        "group": 1,
        "pattern": re.compile(
            r"(?i)aws(?:_|-)?secret(?:_|-)?(?:access)?(?:_|-)?key[\"']?\s*[:=]\s*[\"']([A-Za-z0-9/+=]{40})[\"']"
        ),
    },
    {
        "name": "Google API Key",
        "type": API_KEY,
        "tier": "specific",
        "pattern": re.compile(r"AIza[0-9A-Za-z_\-]{35}"),
    },
    {
        "name": "Slack Token",
        "type": ACCESS_TOKEN,
        "tier": "specific",
        "pattern": re.compile(r"xox[baprs]-[0-9a-zA-Z-]{10,48}"),
    },
    {
        "name": "Stripe Live Key",
        "type": API_KEY,
        "tier": "specific",
        "pattern": re.compile(r"(?:sk|pk)_live_[0-9a-zA-Z]{20,}"),
    },
    {
        "name": "Private Key Block",
        "type": PRIVATE_KEY,
        "tier": "specific",
        "pattern": re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
    },
    {
        "name": "SSH Public Key",
        "type": SSH_KEY,
        "tier": "specific",
        "pattern": re.compile(r"ssh-(?:rsa|ed25519|dss) [A-Za-z0-9+/=]{20,}"),
    },
    {
        "name": "JWT-like Token",
        "type": JWT,
        "tier": "specific",
        "pattern": re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    },
    {
        "name": "Database Connection String",
        "type": CONNECTION_STRING,
        "tier": "structural",
        "pattern": re.compile(
            r"(?i)\b(?:mongodb(?:\+srv)?|mysql|postgres(?:ql)?|redis|amqp)://[^\s\"'<>]{6,200}"
        ),
    },
    {
        "name": "Bearer Token",
        "type": AUTH_TOKEN,
        "tier": "structural",
        "group": 1,
        "pattern": re.compile(r"(?i)Authorization:\s*Bearer\s+([A-Za-z0-9\-_.]{10,256})"),
    },
    {
        "name": "Database Credential Assignment",
        "type": DATABASE_CREDENTIAL,
        "tier": "structural",
        "group": 1,
        "pattern": re.compile(
            r"(?i)\b(?:db|database)[_-]?(?:password|pass|pwd)[\"']?\s*[:=]\s*[\"']?([^\s\"';,]{4,64})[\"']?"
        ),
    },
    {
        "name": "API Key Assignment",
        "type": API_KEY,
        "tier": "generic",
        "group": 1,
        "pattern": re.compile(
            r"(?i)\b(?:api[_-]?key|apikey)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{16,64})[\"']?"
        ),
    },
    {
        "name": "Access Token Assignment",
        "type": ACCESS_TOKEN,
        "tier": "generic",
        "group": 1,
        "pattern": re.compile(r"(?i)\baccess[_-]?token[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-.]{16,128})[\"']?"),
    },
    {
        "name": "Auth Token Assignment",
        "type": AUTH_TOKEN,
        "tier": "generic",
        "group": 1,
        "pattern": re.compile(
            r"(?i)\bauth(?:orization)?[_-]?token[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-.]{16,128})[\"']?"
        ),
    },
    {
        "name": "Password Assignment",
        "type": PASSWORD,
        "tier": "generic",
        "group": 1,
        "pattern": _PASSWORD_PATTERN,
    },
    {
        "name": "Generic Secret Assignment",
        "type": GENERIC_SECRET,
        "tier": "generic",
        "group": 1,
        "pattern": re.compile(
            r"(?i)\b(?:secret|token|key)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9\-_+/=]{12,64})[\"']?"
        ),
    },
]

# Item 19's hash-like detection - a whole-word hex string of exactly one of the four
# common digest lengths. `\b` on both ends means a 64-char hex string is never
# double-counted as containing a 32-char match (the character right after position 32 is
# still a hex/word character, so no boundary exists there).
HASH_PATTERN = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{128}\b")

USERNAME_PATTERN = re.compile(
    r"(?i)\b(?:username|user|login|uname)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_.\-@]{2,40})[\"']?"
)


def shannon_entropy(value: str) -> float:
    """Item 10's entropy analysis - higher for "a8F!k2Lx9Qp...", near zero for
    "aaaaaaaaaaaa". Never used alone to decide anything (item 10's rule): only ever one
    input into ConfidenceEngine's combined score."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for character in value:
        counts[character] = counts.get(character, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


@dataclass
class RawCandidate:
    """In-memory-only intermediate result (item 14) - `value` never leaves this object;
    core/secrets/secret_engine.py masks it into a models.secret.Secret before anything
    else (a report, a log line, a return value) ever sees it."""

    value: str
    type: str
    source: str
    location: str
    pattern_name: str
    strength_tier: str
    entropy_score: float
    has_context_boost: bool


@dataclass
class RawCredential:
    """Item 3/23's Credential Pair candidate - only created when a password-looking
    value was found near a username, never for a username alone."""

    username: str
    password_value: str
    secret_type: str
    source: str
    location: str


class SecretDetector:
    """Ders 40 item 7's Evidence -> Normalize -> Pattern Detection -> Candidate step.
    Scans whatever evidence a scan already collected (HTML, JavaScript, headers, config/
    environment file bodies - item 11) for pattern matches, attaches entropy and a
    context-boost flag to each (item 9/10), and separately looks for username+password
    pairs (item 23). Classification/confidence/masking are deliberately not this class's
    job - see secret_classifier.py/confidence_engine.py/secret_masker.py."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_secrets_config()
        detection_config = self.config.get("detection", {})
        self.context_keywords = [
            keyword.lower() for keyword in detection_config.get("context_keywords", DEFAULT_CONTEXT_KEYWORDS)
        ]
        self.max_js_files: int = detection_config.get("max_js_files", DEFAULT_MAX_JS_FILES)
        self.strength_scores: Dict[str, float] = self.config.get("confidence", {}).get(
            "pattern_strength", DEFAULT_STRENGTH_SCORES
        )

    def detect(self, evidence: Dict[str, Any]) -> Tuple[List[RawCandidate], List[RawCredential]]:
        candidates: List[RawCandidate] = []
        credentials: List[RawCredential] = []

        html = evidence.get("html") or ""
        if html:
            self._scan_into(html, SOURCE_HTML, "HTML", candidates, credentials)

        javascript_sources = (evidence.get("javascript") or {}).items()
        for url, text in list(javascript_sources)[: self.max_js_files]:
            if text:
                self._scan_into(text, SOURCE_JAVASCRIPT, url, candidates, credentials)

        for name, value in (evidence.get("headers") or {}).items():
            self._scan_into(f"{name}: {value}", SOURCE_HEADER, f"header:{name}", candidates, credentials)

        for path, text in (evidence.get("config_files") or {}).items():
            source = SOURCE_ENVIRONMENT_FILE if ".env" in path.lower() else SOURCE_CONFIG
            if text:
                self._scan_into(text, source, path, candidates, credentials)

        return candidates, credentials

    def strength_for(self, tier: str) -> float:
        return self.strength_scores.get(tier, DEFAULT_STRENGTH_SCORES["generic"])

    def _scan_into(
        self,
        text: str,
        source: str,
        location_label: str,
        candidates: List[RawCandidate],
        credentials: List[RawCredential],
    ) -> None:
        claimed_spans: List[Tuple[int, int]] = []

        for spec in SECRET_PATTERNS:
            group = spec.get("group", 0)
            for match in spec["pattern"].finditer(text):
                value = match.group(group)
                if not value or self._is_placeholder(value):
                    continue
                span = match.span(group)
                if self._overlaps(span, claimed_spans):
                    continue
                claimed_spans.append(span)
                candidates.append(
                    self._build_candidate(
                        value,
                        spec["type"],
                        "generic" if spec["type"] == HASH else spec["tier"],
                        source,
                        location_label,
                        text,
                        span[0],
                    )
                )

        for match in HASH_PATTERN.finditer(text):
            span = match.span()
            if self._overlaps(span, claimed_spans):
                continue
            value = match.group(0)
            claimed_spans.append(span)
            candidates.append(
                self._build_candidate(value, HASH, "generic", source, location_label, text, span[0])
            )

        credentials.extend(self._find_credential_pairs(text, source, location_label))

    def _build_candidate(
        self,
        value: str,
        secret_type: str,
        tier: str,
        source: str,
        location_label: str,
        text: str,
        start_offset: int,
    ) -> RawCandidate:
        line_number = text.count("\n", 0, start_offset) + 1
        return RawCandidate(
            value=value,
            type=secret_type,
            source=source,
            location=f"{location_label}:{line_number}",
            pattern_name=secret_type,
            strength_tier=tier,
            entropy_score=min(1.0, shannon_entropy(value) / 4.5),
            has_context_boost=self._has_context_boost(text, start_offset),
        )

    def _has_context_boost(self, text: str, start_offset: int) -> bool:
        window = text[max(0, start_offset - 120) : start_offset].lower()
        return any(keyword in window for keyword in self.context_keywords)

    def _overlaps(self, span: Tuple[int, int], claimed_spans: List[Tuple[int, int]]) -> bool:
        return any(span[0] < end and start < span[1] for start, end in claimed_spans)

    def _is_placeholder(self, value: str) -> bool:
        return value.strip().lower() in PLACEHOLDER_VALUES

    def _find_credential_pairs(self, text: str, source: str, location_label: str) -> List[RawCredential]:
        lines = text.splitlines()
        credentials: List[RawCredential] = []

        for index, line in enumerate(lines):
            username_match = USERNAME_PATTERN.search(line)
            if not username_match or self._is_placeholder(username_match.group(1)):
                continue

            for offset in (0, 1, 2):
                candidate_index = index + offset
                if candidate_index >= len(lines):
                    break
                password_match = _PASSWORD_PATTERN.search(lines[candidate_index])
                if password_match and not self._is_placeholder(password_match.group(1)):
                    credentials.append(
                        RawCredential(
                            username=username_match.group(1),
                            password_value=password_match.group(1),
                            secret_type=PASSWORD,
                            source=source,
                            location=f"{location_label}:{index + 1}",
                        )
                    )
                    break

        return credentials
