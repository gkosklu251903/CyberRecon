from typing import Any, Dict, List, Optional

from core.attack_surface.surface_engine import AttackSurfaceEngine
from core.correlation.correlation_engine import AssetFindingCorrelationEngine
from core.correlation.correlation_graph import CorrelationGraphBuilder
from core.ctf.ctf_engine import summarize_evidence, summarize_risk
from core.ctf.evidence_chain import EvidenceChain
from core.ctf.evidence_manager import EvidenceManager
from core.ctf.progress_engine import ProgressEngine
from core.ctf.timeline import Timeline
from core.posture.posture_analyzer import DEFAULT_SEVERITY_WEIGHT
from core.posture.posture_engine import SecurityPostureEngine
from core.secrets.secret_engine import SecretIntelligenceEngine
from core.vulnerability.vulnerability_engine import VulnerabilityEngine
from models.attack_surface import EXPOSURE_EXTERNAL
from models.finding_lifecycle import FindingLifecycle

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low")


def _severity_counts(findings: list) -> Dict[str, int]:
    counts = {level: 0 for level in SEVERITY_LEVELS}
    for finding in findings:
        severity = finding.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts


def _plugin_findings(plugin_results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ders 35 item 17: Plugin -> Finding -> Correlation Engine -> Risk Engine -> Security
    Posture. Plugin findings run *after* Ders 31's AdvancedRiskEngine already scored this
    scan's own findings, so they never went through RiskScorer - they get an honest stand-in
    score straight off their declared severity (the same 0-100 "how bad" scale Ders 34's
    posture categories already use), not a fabricated advanced-risk breakdown."""
    findings: List[Dict[str, Any]] = []
    for result in plugin_results:
        for finding in result.get("findings") or []:
            if not finding.get("title"):
                continue
            scored = dict(finding)
            scored.setdefault("category", "Plugin")
            if not isinstance(scored.get("risk"), dict):
                severity = scored.get("severity", "Info")
                scored["risk"] = {
                    "score": DEFAULT_SEVERITY_WEIGHT.get(severity, DEFAULT_SEVERITY_WEIGHT["Info"]),
                    "priority": severity,
                }
            findings.append(scored)
    return findings


def build_report(
    scan_result: Dict[str, Any],
    historical: Optional[Dict[str, Any]] = None,
    lifecycles: Optional[List[FindingLifecycle]] = None,
) -> Dict[str, Any]:
    secret_discovery_report = scan_result.get("secret_discovery_report", {})
    secret_findings = secret_discovery_report.get("decision_payload", {}).get("findings", [])
    api_report = scan_result.get("api_report", {})
    tech_fingerprint_report = scan_result.get("tech_fingerprint_report", {})
    auth_session_report = scan_result.get("auth_session_report", {})

    # Ders 33: Asset & Finding Correlation 2.0 - groups the same priority_findings the
    # Knowledge Graph (scan_result["graph"]) and Ders 31's condition-chains already scored
    # by asset, folding in Ders 32's finding lifecycles for historical persistence.
    decision_engine_report = scan_result.get("decision_engine", {}) or {}
    all_findings = decision_engine_report.get("priority_findings", []) + _plugin_findings(
        scan_result.get("plugin_results", [])
    )
    asset_correlation_results = AssetFindingCorrelationEngine().correlate(
        findings=all_findings,
        target=scan_result.get("target", ""),
        condition_correlations=(decision_engine_report.get("advanced_risk", {}) or {}).get(
            "correlations", []
        ),
        lifecycles=lifecycles or [],
    )

    # Ders 38: Attack Surface Intelligence - reshapes the Knowledge Graph (Ders 26,
    # scan_result["graph"]) into a scored asset inventory (exposure/criticality/risk,
    # priority ranking, shadow asset detection), computed before Security Posture so its
    # headline counts (item 15) can feed straight into the posture score without a second
    # graph traversal.
    attack_surface = AttackSurfaceEngine().build(
        target=scan_result.get("target", ""), graph=scan_result.get("graph", {})
    )
    attack_surface_dict = attack_surface.to_dict()
    posture_attack_surface = {
        "assets": len(attack_surface.assets),
        "external": sum(1 for asset in attack_surface.assets if asset.exposure_class == EXPOSURE_EXTERNAL),
        "high_exposure": attack_surface.exposure_summary.get("high", 0),
        "unknown": len(attack_surface.unknown_assets),
    }

    # Ders 39: Vulnerability Intelligence & CVE Correlation - matches each asset's
    # detected technology/version (Ders 3/4) against known CVEs, folding in that same
    # asset's Exposure/Criticality (Ders 38, just computed above) so the same CVE can
    # carry a different operational priority depending on which asset it was found on.
    # Every match is POTENTIAL only - this never runs or confirms an exploit.
    vulnerability_engine = VulnerabilityEngine()
    vulnerability_matches = vulnerability_engine.correlate_from_scan(attack_surface, scan_result)
    vulnerability_summary = vulnerability_engine.summary(vulnerability_matches)
    posture_vulnerabilities = {
        "potential_matches": vulnerability_summary["total_matches"],
        "critical": vulnerability_summary["critical"],
        "high": vulnerability_summary["high"],
    }

    # Ders 40: Credential & Secret Intelligence - core/pipeline.py's "secret_intelligence"
    # stage already detected/classified/masked/fingerprinted/deduplicated candidates
    # during the scan itself (it needs the raw HTML/JS/header evidence, which only exists
    # then); this only adds the risk correlation step, combining each secret's own
    # Severity + Confidence with this same asset's Exposure/Criticality (Ders 38).
    secret_engine = SecretIntelligenceEngine()
    secret_intelligence = secret_engine.correlate_risk(
        scan_result.get("secret_intelligence", {}), attack_surface
    )
    secret_summary = secret_intelligence.get("summary", {})
    posture_secrets = {
        "total_candidates": secret_summary.get("total_candidates", 0),
        "high_confidence": secret_summary.get("high_confidence", 0),
        "critical": sum(
            1 for secret in secret_intelligence.get("secrets", []) if secret.get("severity") == "CRITICAL"
        ),
    }

    # Ders 41: CTF Progress & Evidence Intelligence - reshapes everything Ders 38
    # (assets)/39 (CVE matches)/40 (secrets) and this scan's own flag_detection stage
    # already found into one Evidence timeline/chain and a 9-stage CTF Progress
    # dashboard. No session is created/persisted here (that's the `ctf` CLI command's
    # job, item 24/25) - a plain `scan`/`report` run only computes this section fresh.
    vulnerability_match_dicts = [match.to_dict() for match in vulnerability_matches]
    flag_candidates = scan_result.get("flag_detection", {}).get("flags", [])
    ctf_evidence = EvidenceManager().build(
        target=scan_result.get("target", ""),
        attack_surface=attack_surface,
        secret_intelligence=secret_intelligence,
        vulnerability_matches=vulnerability_match_dicts,
        flag_candidates=flag_candidates,
    )
    ctf_progress = ProgressEngine().evaluate(ctf_evidence)
    ctf_findings = (
        [{"finding_type": "SECRET", **secret} for secret in secret_intelligence.get("secrets", [])]
        + [{"finding_type": "VULNERABILITY", **match} for match in vulnerability_match_dicts]
        + [{"finding_type": "FLAG", **flag} for flag in flag_candidates]
    )

    # Ders 34: Security Posture Engine - combines Ders 31's risk, Ders 33's correlation
    # (computed just above) and Ders 32's history/trend into one overall score/grade,
    # rather than a fourth independent scoring pass.
    risk_trend = (
        (historical or {}).get("risk_trend", {}).get("trend") if (historical or {}).get("available") else None
    )
    security_posture = SecurityPostureEngine().evaluate(
        target=scan_result.get("target", ""),
        findings=all_findings,
        network_report=scan_result.get("network_report", {}),
        threat_intel_report=scan_result.get("threat_intel", {}),
        port_report=scan_result.get("port_report", {}),
        api_report=api_report,
        lifecycles=lifecycles or [],
        correlation_results=asset_correlation_results,
        risk_trend=risk_trend,
        recommendations=decision_engine_report.get("recommendations", []),
        attack_surface=posture_attack_surface,
        vulnerabilities=posture_vulnerabilities,
        secrets=posture_secrets,
    )

    return {
        "target": scan_result["target"],
        "url": str(scan_result["url"]),
        "http": {
            "url": str(scan_result["url"]),
            "status": scan_result["status"],
            "server": scan_result["server"],
            "content_type": scan_result["content_type"],
            "title": scan_result["title"],
            "language": scan_result["language"],
            "page_size": scan_result["page_size"],
            "time": scan_result["time"],
        },
        "dns": scan_result["network_report"].get("dns_records", {}),
        "ssl": scan_result["network_report"].get("ssl_info", {}),
        "ports": scan_result["port_report"].get("ports", []),
        "technologies": scan_result["technology_report"].get("technologies", []),
        "findings": scan_result["decision_report"].get("findings", []),
        "risk": scan_result["decision_report"].get("risk_summary", {}),
        "recommendations": scan_result["decision_report"].get("recommendations", []),
        "owasp": scan_result["decision_report"].get("owasp_top10", []),
        "mitre": scan_result["decision_report"].get("mitre_techniques", []),
        "asset_summary": scan_result["decision_report"].get("asset_summary", {}),
        "robots": scan_result.get("content_report", {}).get("robots", {}),
        "sitemap": scan_result.get("content_report", {}).get("sitemap", {}),
        "web_analysis": scan_result.get("web_analysis_report", {}),
        "secret_discovery": secret_discovery_report,
        "secret_discovery_summary": _severity_counts(secret_findings),
        "api": {
            "endpoints": api_report.get("discovery", {}).get("endpoints", []),
            "swagger": api_report.get("swagger", {}),
            "graphql": api_report.get("graphql", {}),
            "rest": api_report.get("rest", {}),
            "authentication": api_report.get("authentication", {}),
            "rate_limit": api_report.get("rate_limit", {}),
            "json_schema": api_report.get("json_schema", {}),
            "risk": {
                "total_risk_score": api_report.get("total_risk_score", 0),
                "findings": api_report.get("decision_payload", {}).get("findings", []),
            },
        },
        "tech_fingerprint": {
            "cms": tech_fingerprint_report.get("cms", {}),
            "backend": tech_fingerprint_report.get("frameworks", {}).get("backend", {}),
            "frontend": tech_fingerprint_report.get("frameworks", {}).get("frontend", {}),
            "server": tech_fingerprint_report.get("server", {}).get("server"),
            "cdn": tech_fingerprint_report.get("server", {}).get("cdn", []),
            "language": tech_fingerprint_report.get("language", {}),
            "waf": tech_fingerprint_report.get("waf", {}),
            "database": tech_fingerprint_report.get("database", {}),
            "risk": {
                "total_risk_score": tech_fingerprint_report.get("total_risk_score", 0),
                "findings": tech_fingerprint_report.get("decision_payload", {}).get("findings", []),
            },
        },
        "authentication": {
            "discovery": auth_session_report.get("discovery", {}),
            "login_forms": auth_session_report.get("login_forms", {}),
            "session": auth_session_report.get("session", {}),
            "jwt": auth_session_report.get("jwt", {}),
            "csrf": auth_session_report.get("csrf", {}),
            "mfa": auth_session_report.get("mfa", {}),
            "password_policy": auth_session_report.get("password_policy", {}),
            "summary": auth_session_report.get("summary", {}),
            "risk": {
                "total_risk_score": auth_session_report.get("total_risk_score", 0),
                "findings": auth_session_report.get("decision_payload", {}).get("findings", []),
            },
        },
        "decision": scan_result["decision_report"],
        "decision_engine": scan_result.get("decision_engine", {}),
        "graph": scan_result.get("graph", {}),
        "attack_surface_intelligence": attack_surface_dict,
        "vulnerability_intelligence": {
            "summary": vulnerability_summary,
            "matches": [match.to_dict() for match in vulnerability_matches],
            "by_asset": vulnerability_engine.by_asset(vulnerability_matches),
        },
        "secret_intelligence": secret_intelligence,
        "ctf": {
            "progress": ctf_progress,
            "evidence": [item.to_dict() for item in ctf_evidence],
            "evidence_summary": summarize_evidence(ctf_evidence),
            "chain": [link.to_dict() for link in EvidenceChain().build(ctf_evidence)],
            "timeline": Timeline().build(ctf_evidence),
            "flag_candidates": flag_candidates,
            "risk_summary": summarize_risk(ctf_findings),
        },
        "threat_intelligence": scan_result.get("threat_intel", {}),
        "passive_recon": scan_result.get("passive_recon", {}),
        "historical": historical if historical is not None else {"available": False},
        "asset_correlation": [result.to_dict() for result in asset_correlation_results],
        "correlation_graph": CorrelationGraphBuilder().build(asset_correlation_results),
        "security_posture": security_posture.to_dict(),
        "plugin_results": scan_result.get("plugin_results", []),
    }
