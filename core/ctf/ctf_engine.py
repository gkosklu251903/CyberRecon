from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from core.ctf.evidence_chain import EvidenceChain
from core.ctf.evidence_manager import EvidenceManager, load_ctf_config
from core.ctf.progress_engine import ProgressEngine
from core.ctf.session_manager import SessionManager
from core.ctf.timeline import Timeline
from models.attack_surface import AttackSurface
from models.ctf_session import CTFSession
from models.evidence import (
    CREDENTIAL,
    ENDPOINT,
    FLAG,
    PORT,
    SECRET,
    SERVICE,
    TECHNOLOGY,
    VULNERABILITY,
    Evidence,
)

RISK_SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low")

EVIDENCE_TYPE_TO_SUMMARY_KEY = {
    PORT: "ports",
    SERVICE: "services",
    TECHNOLOGY: "technologies",
    ENDPOINT: "endpoints",
    SECRET: "secrets",
    CREDENTIAL: "secrets",
    VULNERABILITY: "vulnerabilities",
    FLAG: "flag_candidates",
}


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def summarize_evidence(evidence: List[Evidence]) -> Dict[str, int]:
    """Item 27's Evidence Summary counts - a module-level function (not just a
    CTFEngine/CTFSession method) so reporting/report_generator.py can compute the same
    summary for a report that was never persisted as a CTFSession."""
    counts = {key: 0 for key in set(EVIDENCE_TYPE_TO_SUMMARY_KEY.values())}
    for item in evidence:
        key = EVIDENCE_TYPE_TO_SUMMARY_KEY.get(item.type)
        if key:
            counts[key] += 1
    return counts


def summarize_risk(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    """Item 28's Risk Summary - Ders 39/40's own severity labels on a findings list,
    recounted here rather than recomputed."""
    counts = {level: 0 for level in RISK_SEVERITY_LEVELS}
    for finding in findings:
        severity = str(finding.get("severity", "")).title()
        if severity in counts:
            counts[severity] += 1
    return counts


class CTFEngine:
    """Ders 41's top-level orchestrator: wires EvidenceManager (items 1/14-16) +
    EvidenceChain (item 3/4) + ProgressEngine (items 10-13) + SessionManager
    (items 24/25) together into one `build_session()` call - the same "one engine, several
    single-purpose collaborators" shape every other Intelligence-layer engine in this
    codebase already uses (core/vulnerability/vulnerability_engine.py,
    core/secrets/secret_engine.py, core/attack_surface/surface_engine.py)."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        evidence_manager: Optional[EvidenceManager] = None,
        chain: Optional[EvidenceChain] = None,
        timeline: Optional[Timeline] = None,
        progress_engine: Optional[ProgressEngine] = None,
        session_manager: Optional[SessionManager] = None,
    ) -> None:
        self.config = config if config is not None else load_ctf_config()
        self.enabled: bool = self.config.get("enabled", True)
        self.evidence_manager = evidence_manager or EvidenceManager(self.config)
        self.chain = chain or EvidenceChain()
        self.timeline = timeline or Timeline()
        self.progress_engine = progress_engine or ProgressEngine(self.config)
        self.session_manager = session_manager or SessionManager(config=self.config)

    def build_session(
        self,
        target: str,
        attack_surface: Optional[AttackSurface] = None,
        secret_intelligence: Optional[Dict[str, Any]] = None,
        vulnerability_matches: Optional[List[Dict[str, Any]]] = None,
        flag_candidates: Optional[List[Dict[str, Any]]] = None,
        privilege_indicators: Optional[List[Dict[str, Any]]] = None,
        session_id: Optional[str] = None,
        target_url: str = "",
    ) -> CTFSession:
        """Item 13/14/15/16's Evidence -> Progress Engine flow. If `session_id` names an
        existing session (item 25's resume), its accumulated evidence (including any
        manual evidence, item 19) is merged with this scan's newly built evidence -
        nothing a previous scan found is lost just because a rescan didn't happen to
        re-detect it (item 25's "yesterday 66%, today continue", not "restart at 0%").
        `target_url` (the exact scheme/port CyberRecon actually scanned) is only stored
        on a brand-new session - resuming keeps whichever URL the session already has.
        `privilege_indicators` (Ders 42) are already-dict-shaped PrivilegeIndicators -
        each becomes one PRIVILEGE_ESCALATION Evidence item (item 21), but the stage only
        reaches COMPLETED once a human adds USER-sourced confirmation (item 22)."""
        new_evidence = self.evidence_manager.build(
            target,
            attack_surface=attack_surface,
            secret_intelligence=secret_intelligence,
            vulnerability_matches=vulnerability_matches,
            flag_candidates=flag_candidates,
            privilege_indicators=privilege_indicators,
        )
        new_findings = self._findings(
            secret_intelligence, vulnerability_matches, flag_candidates, privilege_indicators
        )

        session = self.session_manager.load(session_id) if session_id else None
        if session is None:
            session = self.session_manager.create(target, target_url=target_url)

        session.evidence = self.evidence_manager.combine(session.evidence, new_evidence)
        session.findings = self._merge_findings(session.findings, new_findings)
        session.progress = self.progress_engine.evaluate(session.evidence)
        session.updated_at = utc_now_iso()

        self.session_manager.save(session)
        return session

    def _merge_findings(
        self, existing: List[Dict[str, Any]], new: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        merged: List[Dict[str, Any]] = []
        seen = set()
        for finding in existing + new:
            # A content-stable identity, never the finding's own "id"/"PI-00N" field -
            # those are reassigned fresh on every analyze() call, so using them here
            # would treat the *same* underlying indicator/secret/CVE found again on a
            # resume as a brand new one instead of merging it (item 25's resume rule).
            key = (
                finding.get("finding_type"),
                finding.get("cve_id")
                or finding.get("fingerprint")
                or finding.get("masked_value")
                or finding.get("description")
                or finding.get("location"),
            )
            if key in seen:
                continue
            seen.add(key)
            merged.append(finding)
        return merged

    def add_manual_evidence(
        self,
        session: CTFSession,
        evidence_type: str,
        description: str,
        location: str = "manual",
        confidence: float = 1.0,
        tags: Optional[List[str]] = None,
        notes: Optional[List[str]] = None,
    ) -> Evidence:
        """Item 19/20/21 - lets a user add their own Evidence (a privilege-escalation
        lead, a manual observation) so CyberRecon doubles as a real CTF notebook, not
        just an automated scanner's output."""
        item = Evidence(
            id=f"E-{len(session.evidence) + 1:03d}",
            type=evidence_type,
            source="USER",
            location=location,
            description=description,
            confidence=confidence,
            related_asset=session.target,
            timestamp=utc_now_iso(),
            tags=list(tags or []),
            notes=list(notes or []),
        )
        session.evidence.append(item)
        session.progress = self.progress_engine.evaluate(session.evidence)
        session.updated_at = utc_now_iso()
        self.session_manager.save(session)
        return item

    def chain_for(self, session: CTFSession):
        return self.chain.build(session.evidence)

    def graph_for(self, session: CTFSession) -> Dict[str, Any]:
        return self.chain.graph(session.evidence)

    def timeline_for(self, session: CTFSession) -> List[Dict[str, Any]]:
        return self.timeline.build(session.evidence)

    def evidence_summary(self, session: CTFSession) -> Dict[str, int]:
        """Item 27's Evidence Summary counts."""
        return summarize_evidence(session.evidence)

    def risk_summary(self, session: CTFSession) -> Dict[str, int]:
        """Item 28's Risk Summary - Ders 39/40's own severity labels on this session's
        accumulated findings, recounted here rather than recomputed."""
        return summarize_risk(session.findings)

    def _findings(
        self,
        secret_intelligence: Optional[Dict[str, Any]],
        vulnerability_matches: Optional[List[Dict[str, Any]]],
        flag_candidates: Optional[List[Dict[str, Any]]],
        privilege_indicators: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for secret in (secret_intelligence or {}).get("secrets", []):
            findings.append({"finding_type": "SECRET", **secret})
        for match in vulnerability_matches or []:
            findings.append({"finding_type": "VULNERABILITY", **match})
        for flag in flag_candidates or []:
            findings.append({"finding_type": "FLAG", **flag})
        for indicator in privilege_indicators or []:
            findings.append({"finding_type": "PRIVILEGE_ESCALATION", **indicator})
        return findings
