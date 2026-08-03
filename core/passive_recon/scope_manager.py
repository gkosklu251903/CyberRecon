from __future__ import annotations

from dataclasses import dataclass, field
from typing import List

from models.asset import SCOPE_IN, SCOPE_OUT


@dataclass
class ScopeConfig:
    allowed_domains: List[str] = field(default_factory=list)
    allow_subdomains: bool = True


class ScopeManager:
    """Decides whether a discovered hostname belongs to the engagement (Ders 28 item 8) -
    e.g. a certificate's SAN list can legitimately contain unrelated domains
    (shared hosting, a multi-domain cert) that must never be treated as part of this
    target's attack surface (item 9). Fails *closed*: with no allowed domains configured,
    nothing is in scope, rather than defaulting to "everything is fair game"."""

    def __init__(self, config: ScopeConfig) -> None:
        self.config = config
        self._allowed = [
            domain.strip().lower().rstrip(".") for domain in config.allowed_domains if domain.strip()
        ]

    def is_in_scope(self, hostname: str) -> bool:
        if not self._allowed:
            return False

        normalized = hostname.strip().lower().rstrip(".")
        for allowed in self._allowed:
            if normalized == allowed:
                return True
            if self.config.allow_subdomains and normalized.endswith(f".{allowed}"):
                return True
        return False

    def classify(self, hostname: str) -> str:
        return SCOPE_IN if self.is_in_scope(hostname) else SCOPE_OUT
