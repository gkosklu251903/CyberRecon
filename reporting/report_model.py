from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

REPORTING_CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "reporting.yaml"
DEFAULT_TOOL_NAME = "CyberRecon"
DEFAULT_TOOL_VERSION = "0.3"
DEFAULT_HASH_ALGORITHM = "sha256"


def load_reporting_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/reporting.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults - same resilience
    philosophy as core/risk/risk_factors.load_risk_config."""
    resolved_path = path or REPORTING_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


@dataclass
class ReportMetadata:
    """Ders 37 item 19 - every report carries an id, when it was generated, and which
    tool/version produced it, independent of the target being scanned."""

    report_id: str
    generated_at: str
    tool: str
    version: str
    target: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "report_id": self.report_id,
            "generated_at": self.generated_at,
            "tool": self.tool,
            "version": self.version,
            "target": self.target,
        }


@dataclass
class Report:
    """Ders 37 item 1's Unified Report Model - every renderer (JSON/HTML/PDF, and any
    future Markdown/CSV/SARIF renderer, item 22/23) reads from *this*, not from three
    independently-shaped copies of the scan. Built once by `Report.from_scan_report()`
    out of reporting.report_generator.build_report()'s already-computed dict - no new
    scoring/correlation logic lives here, only reshaping into the sections a
    professional assessment report actually presents in."""

    metadata: ReportMetadata
    target: str
    scan: Dict[str, Any] = field(default_factory=dict)
    executive_summary: Dict[str, Any] = field(default_factory=dict)
    security_posture: Dict[str, Any] = field(default_factory=dict)
    findings: List[Dict[str, Any]] = field(default_factory=list)
    correlations: List[Dict[str, Any]] = field(default_factory=list)
    attack_surface: Dict[str, Any] = field(default_factory=dict)
    vulnerabilities: Dict[str, Any] = field(default_factory=dict)
    secrets: Dict[str, Any] = field(default_factory=dict)
    ctf: Dict[str, Any] = field(default_factory=dict)
    privilege: Dict[str, Any] = field(default_factory=dict)
    decisions: Dict[str, Any] = field(default_factory=dict)
    historical_analysis: Dict[str, Any] = field(default_factory=dict)
    mitre_mapping: Dict[str, Any] = field(default_factory=dict)
    owasp_mapping: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[Dict[str, Any]] = field(default_factory=list)
    plugins: List[Dict[str, Any]] = field(default_factory=list)
    integrity_hash: Optional[str] = None
    # The full, deeply-detailed pre-Ders-37 report dict (every per-module section:
    # web_analysis, secret_discovery, tech_fingerprint, ...) - nothing built by Ders 22-36
    # is lost, it's just not duplicated into the sections above. Excluded from to_dict()
    # by default; pass include_raw=True for callers that want it (e.g. an "Appendix").
    raw: Dict[str, Any] = field(default_factory=dict, repr=False)

    def to_dict(self, include_raw: bool = False) -> Dict[str, Any]:
        payload = {
            "metadata": self.metadata.to_dict(),
            "target": self.target,
            "scan": self.scan,
            "executive_summary": self.executive_summary,
            "security_posture": self.security_posture,
            "findings": self.findings,
            "correlations": self.correlations,
            "attack_surface": self.attack_surface,
            "vulnerabilities": self.vulnerabilities,
            "secrets": self.secrets,
            "ctf": self.ctf,
            "privilege": self.privilege,
            "decisions": self.decisions,
            "historical_analysis": self.historical_analysis,
            "mitre_mapping": self.mitre_mapping,
            "owasp_mapping": self.owasp_mapping,
            "recommendations": self.recommendations,
            "plugins": self.plugins,
            "integrity_hash": self.integrity_hash,
        }
        if include_raw:
            payload["raw"] = self.raw
        return payload

    def compute_hash(self, algorithm: str = DEFAULT_HASH_ALGORITHM) -> str:
        """Ders 37 item 20 - a hash over the report's *content* only. `metadata` is
        deliberately excluded entirely: `report_id` is a random identifier and
        `generated_at` a timestamp, neither reflects the assessment itself, so two
        reports built from identical scan data hash identically even though their
        envelopes differ - only a later edit to the findings/recommendations/etc.
        changes the hash."""
        payload = self.to_dict()
        payload.pop("integrity_hash", None)
        payload.pop("metadata", None)
        canonical = json.dumps(payload, sort_keys=True, default=str, ensure_ascii=False).encode("utf-8")
        return hashlib.new(algorithm, canonical).hexdigest()

    @classmethod
    def from_scan_report(cls, report: Dict[str, Any], config: Optional[Dict[str, Any]] = None) -> "Report":
        """Builds the unified model from reporting.report_generator.build_report()'s
        output dict - the single place every Ders 22-36 engine's result already lands."""
        config = config if config is not None else load_reporting_config()
        tool_config = config.get("tool", {})
        integrity_config = config.get("integrity", {})

        decision_engine = report.get("decision_engine", {}) or {}
        posture_payload = report.get("security_posture", {}) or {}
        posture = posture_payload.get("security_posture", {})
        historical = report.get("historical") or {"available": False}
        findings = decision_engine.get("priority_findings", [])
        graph = report.get("graph", {}) or {}
        attack_surface_intelligence = report.get("attack_surface_intelligence", {}) or {}
        raw_vulnerability_intelligence = report.get("vulnerability_intelligence", {}) or {}
        vulnerability_intelligence = {
            "summary": raw_vulnerability_intelligence.get("summary", {}),
            "matches": raw_vulnerability_intelligence.get("matches", []),
            "by_asset": raw_vulnerability_intelligence.get("by_asset", {}),
        }
        raw_secret_intelligence = report.get("secret_intelligence", {}) or {}
        secret_intelligence = {
            "summary": raw_secret_intelligence.get("summary", {}),
            "secrets": raw_secret_intelligence.get("secrets", []),
            "credentials": raw_secret_intelligence.get("credentials", []),
            "duplicate_count": raw_secret_intelligence.get("duplicate_count", 0),
        }
        raw_ctf = report.get("ctf", {}) or {}
        ctf = {
            "progress": raw_ctf.get("progress", {}),
            "evidence": raw_ctf.get("evidence", []),
            "evidence_summary": raw_ctf.get("evidence_summary", {}),
            "chain": raw_ctf.get("chain", []),
            "timeline": raw_ctf.get("timeline", []),
            "flag_candidates": raw_ctf.get("flag_candidates", []),
            "risk_summary": raw_ctf.get("risk_summary", {}),
        }
        raw_privilege = report.get("privilege_analysis", {}) or {}
        privilege = {
            "platform": raw_privilege.get("platform"),
            "user": raw_privilege.get("user"),
            "summary": raw_privilege.get("summary", {}),
            "indicators": raw_privilege.get("indicators", []),
        }
        raw_decisions = report.get("decisions", {}) or {}
        decision_items = raw_decisions.get("items", [])
        decision_priority_counts: Dict[str, int] = {}
        for item in decision_items:
            priority = item.get("priority", "INFO")
            decision_priority_counts[priority] = decision_priority_counts.get(priority, 0) + 1
        decisions = {
            "summary": {"total": len(decision_items), "by_priority": decision_priority_counts},
            "items": decision_items,
        }

        metadata = ReportMetadata(
            report_id=f"R-{datetime.now(timezone.utc):%Y}-{uuid.uuid4().hex[:6].upper()}",
            generated_at=datetime.now(timezone.utc).isoformat(),
            tool=tool_config.get("name", DEFAULT_TOOL_NAME),
            version=tool_config.get("version", DEFAULT_TOOL_VERSION),
            target=report.get("target", ""),
        )

        model = cls(
            metadata=metadata,
            target=report.get("target", ""),
            scan={
                "url": report.get("url"),
                "http_status": (report.get("http") or {}).get("status"),
                "server": (report.get("http") or {}).get("server"),
            },
            executive_summary=_build_executive_summary(posture, posture_payload, historical, findings),
            security_posture=posture_payload,
            findings=findings,
            correlations=report.get("asset_correlation", []),
            attack_surface={
                "asset_summary": report.get("asset_summary", {}),
                "top_risk_nodes": graph.get("top_risk_nodes", []),
                "attack_paths": graph.get("attack_paths", []),
                # Ders 38 item 16's "ATTACK SURFACE" report section - Total Assets/
                # Domains/Subdomains/IPs/Services/Web Apps/High Exposure plus the Top
                # Risky Assets ranking, straight off AttackSurfaceEngine's output.
                "inventory": attack_surface_intelligence.get("attack_surface", {}),
                "exposure": attack_surface_intelligence.get("exposure", {}),
                "top_risky_assets": attack_surface_intelligence.get("top_risky_assets", []),
                "shadow_assets": attack_surface_intelligence.get("shadow_assets", {}),
            },
            # Ders 39 item 21/22/23 - "Vulnerability Intelligence" report section: overall
            # Potential Matches + severity counts, the flattened CVE match list (item 23's
            # JSON shape), and the same matches grouped per asset (item 22).
            vulnerabilities=vulnerability_intelligence,
            # Ders 40 item 25/26 - "Secret Intelligence" report section: overall
            # Potential Candidates + confidence-tier counts, the masked Secret list
            # (item 26/27's JSON shape - never a raw value), and any Credential Pairs
            # (item 23) found alongside them.
            secrets=secret_intelligence,
            # Ders 41 items 31/32 - "CTF Progress" report section: the 9-stage
            # completion dashboard, the full Evidence timeline/chain, and a Risk Summary
            # over everything Ders 39/40/this ders' flag detector already found.
            ctf=ctf,
            # Ders 42 items 27/28 - "Privilege Escalation Intelligence" report section.
            # Absent from a normal web scan (`report.get("privilege_analysis")` is only
            # ever populated by the standalone `privilege analyze` CLI command, item 23) -
            # this stays an empty dict for every other report, rendering as "no data".
            privilege=privilege,
            # Ders 43 items 31-34 - "Decision Engine 2.0" report section: every correlated,
            # scored, explainable Decision this run produced. Like `privilege` above, this
            # stays empty for a normal scan unless the caller (e.g. `decision analyze
            # --report`) explicitly populated `report["decisions"]`.
            decisions=decisions,
            historical_analysis=_build_historical_analysis(historical),
            mitre_mapping={
                "tactic_summary": decision_engine.get("mitre_tactic_summary", {}),
                "mappings": decision_engine.get("mitre_mappings", []),
            },
            owasp_mapping={
                "category_summary": decision_engine.get("owasp_category_summary", {}),
                "coverage": decision_engine.get("owasp_coverage", {}),
                "mappings": decision_engine.get("owasp_mappings", []),
            },
            recommendations=decision_engine.get("recommendations", []),
            plugins=report.get("plugin_results", []),
            raw=report,
        )
        model.integrity_hash = model.compute_hash(
            integrity_config.get("hash_algorithm", DEFAULT_HASH_ALGORITHM)
        )
        return model


def _build_executive_summary(
    posture: Dict[str, Any],
    posture_payload: Dict[str, Any],
    historical: Dict[str, Any],
    findings: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Ders 37 item 6 - the non-technical summary a manager reads first. Every number
    here traces back to Ders 34's Security Posture or Ders 32's history, nothing
    recomputed."""
    severity_counts = posture_payload.get("findings", {})
    total_findings = sum(severity_counts.values()) if severity_counts else len(findings)

    trend_sentence = "No historical trend available yet - this is the first recorded scan."
    if historical.get("available"):
        trend = historical.get("risk_trend", {}).get("trend", "STABLE")
        trend_sentence = {
            "IMPROVING": "Risk trend is improving.",
            "DEGRADING": "Risk trend is degrading.",
            "STABLE": "Risk trend is stable.",
        }.get(trend, "Risk trend is stable.")

    return {
        "narrative": f"The assessment identified {total_findings} findings.",
        "severity_counts": severity_counts,
        "security_score": posture.get("score"),
        "grade": posture.get("grade"),
        "risk": posture.get("risk"),
        "trend": posture.get("trend"),
        "trend_sentence": trend_sentence,
    }


def _build_historical_analysis(historical: Dict[str, Any]) -> Dict[str, Any]:
    """Ders 37 item 12 - "Risk decreased by 29 points" style summary on top of Ders 32's
    raw previous/current scan comparison."""
    if not historical.get("available"):
        return dict(historical)

    risk_trend = historical.get("risk_trend", {})
    delta = risk_trend.get("delta")
    summary_sentence = None
    if delta is not None:
        if delta < 0:
            summary_sentence = f"Risk decreased by {abs(delta)} points."
        elif delta > 0:
            summary_sentence = f"Risk increased by {delta} points."
        else:
            summary_sentence = "Risk is unchanged since the previous scan."

    return {**historical, "summary_sentence": summary_sentence}
