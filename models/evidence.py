from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

# Ders 41 item 2's Evidence type vocabulary - the vocabulary every other CTF module
# classifies against. Ordered roughly the way a real engagement unfolds (item 3's
# Evidence Chain), which core/ctf/evidence_chain.py relies on to link evidence in a
# sensible order without guessing.
RECON = "RECON"
PORT = "PORT"
SERVICE = "SERVICE"
TECHNOLOGY = "TECHNOLOGY"
ENDPOINT = "ENDPOINT"
DIRECTORY = "DIRECTORY"
FILE = "FILE"
SECRET = "SECRET"
CREDENTIAL = "CREDENTIAL"
VULNERABILITY = "VULNERABILITY"
PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
FLAG = "FLAG"

EVIDENCE_TYPES = (
    RECON,
    PORT,
    SERVICE,
    TECHNOLOGY,
    ENDPOINT,
    DIRECTORY,
    FILE,
    SECRET,
    CREDENTIAL,
    VULNERABILITY,
    PRIVILEGE_ESCALATION,
    FLAG,
)

# item 3's chain ordering - the position an evidence type occupies in a typical
# recon -> ... -> flag progression. Two evidence items on the same asset are linked
# lowest-rank-first by core/ctf/evidence_chain.py; ties (e.g. two SECRET items) fall back
# to timestamp order.
EVIDENCE_TYPE_RANK: Dict[str, int] = {
    evidence_type: index for index, evidence_type in enumerate(EVIDENCE_TYPES)
}

# Item 18's source vocabulary. NMAP is kept for a future/plugin-reported external-tool
# source and for user-supplied evidence that names it explicitly - CyberRecon's own port
# evidence is honestly labeled PORT_SCANNER (its actual module), not NMAP.
SOURCE_NMAP = "NMAP"
SOURCE_PORT_SCANNER = "PORT_SCANNER"
SOURCE_HTTP_CLIENT = "HTTP_CLIENT"
SOURCE_DIRECTORY_ENUM = "DIRECTORY_ENUM"
SOURCE_TECH_DETECTOR = "TECH_DETECTOR"
SOURCE_DNS = "DNS"
SOURCE_SECRET_ENGINE = "SECRET_ENGINE"
SOURCE_VULNERABILITY_ENGINE = "VULNERABILITY_ENGINE"
SOURCE_ATTACK_SURFACE_ENGINE = "ATTACK_SURFACE_ENGINE"
SOURCE_FLAG_DETECTOR = "FLAG_DETECTOR"
SOURCE_PRIVILEGE_ENGINE = "PRIVILEGE_ENGINE"
SOURCE_USER = "USER"
SOURCE_PLUGIN = "PLUGIN"

EVIDENCE_SOURCES = (
    SOURCE_NMAP,
    SOURCE_PORT_SCANNER,
    SOURCE_HTTP_CLIENT,
    SOURCE_DIRECTORY_ENUM,
    SOURCE_TECH_DETECTOR,
    SOURCE_DNS,
    SOURCE_SECRET_ENGINE,
    SOURCE_VULNERABILITY_ENGINE,
    SOURCE_ATTACK_SURFACE_ENGINE,
    SOURCE_FLAG_DETECTOR,
    SOURCE_PRIVILEGE_ENGINE,
    SOURCE_USER,
    SOURCE_PLUGIN,
)

CONFIDENCE_LOW = "LOW"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_LEVELS = (CONFIDENCE_LOW, CONFIDENCE_MEDIUM, CONFIDENCE_HIGH)


@dataclass
class Evidence:
    """Item 1's Evidence model - every meaningful signal CyberRecon collects during a CTF/
    lab engagement, from a discovered port to a matched CVE, normalized into one shape so
    core/ctf/evidence_chain.py and progress_engine.py never need to know which earlier
    ders produced it. `related_asset` is the asset value (Ders 38's SurfaceAsset.value),
    not an object reference, so Evidence stays a plain, JSON-safe record."""

    id: str
    type: str
    source: str
    location: str
    description: str
    confidence: float
    related_asset: Optional[str] = None
    timestamp: str = ""
    fingerprint: str = ""
    status: str = "POTENTIAL"
    notes: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.type not in EVIDENCE_TYPES:
            raise ValueError(f"Unknown evidence type: {self.type!r}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "type": self.type,
            "source": self.source,
            "location": self.location,
            "description": self.description,
            "confidence": round(self.confidence, 2),
            "related_asset": self.related_asset,
            "timestamp": self.timestamp,
            "fingerprint": self.fingerprint,
            "status": self.status,
            "notes": list(self.notes),
            "tags": list(self.tags),
            "metadata": dict(self.metadata),
        }


@dataclass(frozen=True)
class EvidenceLink:
    """Item 3/4's Evidence Chain/Graph edge - "this evidence led to that one", built by
    core/ctf/evidence_chain.py off `EVIDENCE_TYPE_RANK`, never asserted by a detector
    itself."""

    source: str
    target: str
    relationship: str = "leads_to"

    def to_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "target": self.target, "relationship": self.relationship}
