from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

from models.target import TARGET_TYPE_DOMAIN, TARGET_TYPE_IP, TARGET_TYPE_URL

# RFC 1123-ish hostname: dot-separated labels, each 1-63 chars, no leading/trailing
# hyphen, at least two labels (a bare TLD like "com" is not a scannable domain).
_DOMAIN_PATTERN = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")
_MAX_DOMAIN_LENGTH = 253


@dataclass
class ValidationResult:
    valid: bool
    target_type: Optional[str]
    reason: Optional[str] = None


class TargetValidator:
    """Syntactic, offline validation of a raw target string (Ders 29 item 7) - no DNS
    lookups, no network I/O. Only decides whether something is *shaped* like a domain,
    IP, or URL; whether it actually resolves/responds is the scanner's job, not this
    layer's."""

    def validate(self, raw: str) -> ValidationResult:
        candidate = (raw or "").strip()
        if not candidate:
            return ValidationResult(valid=False, target_type=None, reason="empty target")

        if " " in candidate or "\t" in candidate:
            return ValidationResult(
                valid=False, target_type=None, reason=f"{candidate!r} contains whitespace"
            )

        parsed = urlparse(candidate)
        if parsed.scheme in ("http", "https"):
            if parsed.hostname:
                return ValidationResult(valid=True, target_type=TARGET_TYPE_URL)
            return ValidationResult(valid=False, target_type=None, reason=f"{candidate!r} has no hostname")

        try:
            ipaddress.ip_address(candidate)
            return ValidationResult(valid=True, target_type=TARGET_TYPE_IP)
        except ValueError:
            pass

        if len(candidate) <= _MAX_DOMAIN_LENGTH and _DOMAIN_PATTERN.match(candidate):
            return ValidationResult(valid=True, target_type=TARGET_TYPE_DOMAIN)

        return ValidationResult(
            valid=False, target_type=None, reason=f"{candidate!r} is not a valid domain, IP, or URL"
        )
