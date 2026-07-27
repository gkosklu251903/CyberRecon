from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class Target:
    """A single scan target, normalized from a raw CLI/file entry."""

    raw: str

    @property
    def host(self) -> str:
        parsed = urlparse(self.raw)
        return parsed.hostname or self.raw

    @property
    def url(self) -> str:
        parsed = urlparse(self.raw)
        if parsed.scheme:
            return self.raw
        return f"https://{self.raw}"
