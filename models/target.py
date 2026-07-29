from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict
from urllib.parse import urlparse

TARGET_TYPE_DOMAIN = "DOMAIN"
TARGET_TYPE_IP = "IP"
TARGET_TYPE_URL = "URL"

TARGET_STATUS_PENDING = "PENDING"
TARGET_STATUS_ACCEPTED = "ACCEPTED"
TARGET_STATUS_INVALID = "INVALID"
TARGET_STATUS_OUT_OF_SCOPE = "OUT_OF_SCOPE"


@dataclass
class Target:
    """A single scan target, normalized from a raw CLI/file entry (Ders 29 item 2).

    `raw` is the original string exactly as given (kept for existing `.host`/`.url`
    consumers); `type` is inferred from it unless the caller already knows it (e.g. from
    TargetValidator). `scope`/`status` start unresolved - core/orchestrator sets them
    once validation and scope enforcement actually run.
    """

    raw: str
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    type: str = ""
    scope: str = "UNKNOWN"
    status: str = TARGET_STATUS_PENDING
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.type:
            self.type = self._infer_type()

    def _infer_type(self) -> str:
        candidate = self.raw.strip()
        parsed = urlparse(candidate)
        if parsed.scheme and parsed.netloc:
            return TARGET_TYPE_URL
        try:
            ipaddress.ip_address(candidate)
            return TARGET_TYPE_IP
        except ValueError:
            return TARGET_TYPE_DOMAIN

    @property
    def value(self) -> str:
        return self.raw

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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "value": self.value,
            "type": self.type,
            "scope": self.scope,
            "status": self.status,
            "metadata": self.metadata,
        }
