from __future__ import annotations

from typing import Any, Dict, List, Optional

from core.ctf.evidence_manager import load_ctf_config
from models.evidence import (
    CREDENTIAL,
    DIRECTORY,
    ENDPOINT,
    FILE,
    FLAG,
    PORT,
    PRIVILEGE_ESCALATION,
    RECON,
    SECRET,
    SERVICE,
    SOURCE_USER,
    TECHNOLOGY,
    VULNERABILITY,
    Evidence,
)

STATUS_NOT_STARTED = "NOT_STARTED"
STATUS_IN_PROGRESS = "IN_PROGRESS"
STATUS_COMPLETED = "COMPLETED"

# Item 10's nine CTF stages, and item 15/16's rule for which Evidence types would prove
# each one is COMPLETED. Order matches item 0's Target -> ... -> CTF Progress diagram.
STAGES = (
    "reconnaissance",
    "port_discovery",
    "service_enumeration",
    "web_enumeration",
    "technology_detection",
    "secret_discovery",
    "vulnerability_analysis",
    "privilege_escalation",
    "flag_evidence",
)

STAGE_EVIDENCE_TYPES: Dict[str, tuple] = {
    "reconnaissance": (RECON,),
    "port_discovery": (PORT,),
    "service_enumeration": (SERVICE,),
    "web_enumeration": (ENDPOINT, DIRECTORY, FILE),
    "technology_detection": (TECHNOLOGY,),
    "secret_discovery": (SECRET, CREDENTIAL),
    "vulnerability_analysis": (VULNERABILITY,),
    "privilege_escalation": (PRIVILEGE_ESCALATION,),
    "flag_evidence": (FLAG,),
}

DEFAULT_MANUAL_STAGES = ("privilege_escalation", "flag_evidence")
# Ders 42 item 22's rule: an auto-detected PrivilegeIndicator becoming Evidence is *not*
# the same as privilege escalation actually having happened - "Indicator found ≠
# Privilege escalation completed". A stage listed here needs at least one Evidence item
# from SOURCE_USER (a human attesting they actually achieved it, item 19-21 of Ders 41)
# to reach COMPLETED; auto-detected evidence alone caps it at IN_PROGRESS.
DEFAULT_REQUIRES_USER_CONFIRMATION = ("privilege_escalation",)


class ProgressEngine:
    """Ders 41 items 10-13 (extended by Ders 42 item 22): turns the Evidence list into a
    9-stage CTF Progress dashboard. Item 11's rule: a stage with real evidence is
    COMPLETED; one of the "requires_manual_evidence" stages (config/ctf.yaml - nothing
    scans for these automatically) with none yet is NOT_STARTED; every other stage with
    none yet is IN_PROGRESS (the scan ran, it just hasn't found anything there yet).
    Item 12's percentage counts only COMPLETED stages - it is explicitly *not* "how much
    of the machine is solved", only how much of CyberRecon's own defined analysis
    finished."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_ctf_config()
        progress_config = self.config.get("progress", {})
        self.enabled: bool = progress_config.get("enabled", True)
        self.manual_stages = set(progress_config.get("requires_manual_evidence", DEFAULT_MANUAL_STAGES))
        self.requires_user_confirmation = set(
            progress_config.get("requires_user_confirmation", DEFAULT_REQUIRES_USER_CONFIRMATION)
        )

    def evaluate(self, evidence: List[Evidence]) -> Dict[str, Any]:
        stages: Dict[str, str] = {}
        completed = 0

        for stage in STAGES:
            matching = [item for item in evidence if item.type in STAGE_EVIDENCE_TYPES[stage]]

            if not matching:
                stages[stage] = STATUS_NOT_STARTED if stage in self.manual_stages else STATUS_IN_PROGRESS
                continue

            if stage in self.requires_user_confirmation and not any(
                item.source == SOURCE_USER for item in matching
            ):
                stages[stage] = STATUS_IN_PROGRESS
                continue

            stages[stage] = STATUS_COMPLETED
            completed += 1

        percent = int((completed / len(STAGES)) * 100) if STAGES else 0
        return {"stages": stages, "completed": completed, "total": len(STAGES), "percent": percent}
