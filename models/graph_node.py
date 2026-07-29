from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict

# Node types the Knowledge Graph understands (Ders 26).
NODE_TYPES = (
    "domain",
    "subdomain",
    "ip",
    "port",
    "service",
    "technology",
    "cms",
    "framework",
    "api",
    "endpoint",
    "authentication",
    "secret",
    "finding",
    "mitre_technique",
    "owasp_category",
    "recommendation",
    "asn",
    "organization",
    "certificate",
    "cdn",
)


@dataclass(frozen=True)
class GraphNode:
    id: str
    type: str
    name: str
    attributes: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in NODE_TYPES:
            raise ValueError(f"Unknown graph node type: {self.type!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {"id": self.id, "type": self.type, "name": self.name, "attributes": self.attributes}


def make_node_id(node_type: str, name: str) -> str:
    """Deterministic id so the same entity (e.g. the same port) is one node even if
    referenced from multiple places while building the graph."""
    return f"{node_type}:{name}"
