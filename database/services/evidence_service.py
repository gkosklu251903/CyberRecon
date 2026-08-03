"""Item 12's Service layer for the `evidence` table - real persistence for what
core/ctf/evidence_manager.EvidenceManager already builds per-scan (models.evidence.
Evidence.to_dict() shaped dicts) but, before this ders, only ever got written into that
scan's report.json. `record_evidence` is written to accept that exact shape, so
dashboard/services/scan_service.py can call it straight off `report_payload["ctf"]
["evidence"]` with no reshaping (see database/models/evidence.py's module docstring for
why `type`/`severity`/`confidence` are promoted to real columns and everything else
lives in `details`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from database.base import ensure_utc
from database.models.evidence import Evidence
from database.repositories.evidence import EvidenceRepository
from database.session import session_scope


def _to_dict(evidence: Evidence) -> Dict[str, Any]:
    return {
        "id": evidence.id,
        "scan_id": evidence.scan_id,
        # `evidence.scan` lazy-loads over the same still-open session_scope() - the one
        # extra bit `frontend/src/pages/EvidencePage.tsx` needs beyond models.evidence.
        # Evidence's own fields (it used to get this for free from the scan it was
        # already iterating, back when the frontend built this list from every
        # completed scan's report.json - see [[project_ders48_dashboard]]).
        "target": evidence.scan.target if evidence.scan is not None else None,
        "type": evidence.type,
        "severity": evidence.severity,
        "confidence": evidence.confidence,
        "created_at": ensure_utc(evidence.created_at).isoformat() if evidence.created_at else None,
        **evidence.details,
    }


def record_evidence(scan_id: str, evidence_items: List[Dict[str, Any]]) -> int:
    rows = []
    for item in evidence_items:
        metadata = item.get("metadata") or {}
        # Excludes "type"/"confidence" (promoted to their own columns) and "id" (the
        # EvidenceManager-assigned id, e.g. "E-001" - unique only *within* one scan, so
        # it's kept as "source_id" rather than risking a collision with this row's own
        # database-assigned primary key once `_to_dict` below spreads `details` back out).
        details = {key: value for key, value in item.items() if key not in ("type", "confidence", "id")}
        if item.get("id"):
            details["source_id"] = item["id"]
        rows.append(
            {
                "scan_id": scan_id,
                "type": item["type"],
                "severity": metadata.get("severity"),
                "confidence": float(item.get("confidence", 0.0)),
                "details": details,
            }
        )
    if not rows:
        return 0
    with session_scope() as session:
        EvidenceRepository(session).bulk_create(rows)
    return len(rows)


def list_evidence(
    *,
    type_: Optional[str] = None,
    severity: Optional[str] = None,
    scan_id: Optional[str] = None,
    limit: int = 2000,
) -> List[Dict[str, Any]]:
    with session_scope() as session:
        rows = EvidenceRepository(session).search(
            type_=type_, severity=severity, scan_id=scan_id, limit=limit
        )
        return [_to_dict(row) for row in rows]
