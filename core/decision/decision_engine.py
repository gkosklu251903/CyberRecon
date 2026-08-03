"""Ders 43 - Decision Engine 2.0.

Orchestrates the item 22 pipeline:

    Evidence -> Normalize -> Correlate -> Apply Rules -> Calculate Score ->
    Calculate Priority -> Generate Reason -> Generate Next Action -> Store Decision

This is a *second*, differently-scoped module from core/decision_engine.py (the
pre-existing, simpler rule engine already wired into the scan pipeline) - deliberately
kept at a different import path (core.decision.decision_engine) so the two never collide.
core/decision/ never runs, exploits, or confirms anything; every recommendation it
produces is a safe analysis step (item 20).
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.decision.action_planner import ActionPlanner
from core.decision.correlation_engine import GLOBAL_ASSET_KEY, AssetGroup, CorrelationEngine
from core.decision.decision_context import DecisionContext
from core.decision.explanation_engine import ExplanationEngine
from core.decision.priority_engine import PriorityEngine
from core.decision.rules import (
    AssetRule,
    CorrelationRule,
    ExposureRule,
    PrivilegeRule,
    SecretRule,
    VulnerabilityRule,
    correlation_bonus,
)
from core.decision.rules.base import category_risk_scores
from core.decision.scoring_engine import ScoringEngine
from core.mitre_mapper import MitreMapper
from models.decision import (
    CATEGORY_CREDENTIAL,
    CATEGORY_ENUMERATION,
    CATEGORY_EVIDENCE,
    CATEGORY_MANUAL_REVIEW,
    CATEGORY_PRIVILEGE,
    CATEGORY_RECON,
    CATEGORY_SECRET,
    CATEGORY_VULNERABILITY,
    CATEGORY_WEB_ANALYSIS,
    Decision,
    DecisionReason,
)

DECISION_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "decision.yaml"
DEFAULT_DECISIONS_DIR = Path(__file__).resolve().parents[2] / "data" / "decision" / "sessions"


def load_decision_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/decision.yaml - same resilience philosophy every prior ders' loader
    already uses (core/privilege/permission_analyzer.load_privilege_config,
    core/ctf/evidence_manager.load_ctf_config): a missing file/key degrades to `{}` /
    `.get(..., default)` rather than raising."""
    resolved_path = path or DECISION_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def _slug(target: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", target).strip("_") or "target"


def save_decisions(target: str, decisions: List[Decision], directory: Optional[Path] = None) -> Path:
    """Item 23's Decision Engine files section has no explicit persistence store, but
    `decision explain`/`decision next` (items 32/33) need to look a Decision up after
    `decision analyze` already ran - one JSON file per target, the same flat-file
    philosophy core/ctf/session_manager.SessionManager already uses."""
    directory = directory or DEFAULT_DECISIONS_DIR
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{_slug(target)}.json"
    with path.open("w", encoding="utf-8") as handle:
        json.dump(
            {"target": target, "decisions": [decision.to_dict() for decision in decisions]},
            handle,
            indent=2,
            ensure_ascii=False,
        )
    return path


def load_decisions(target: str, directory: Optional[Path] = None) -> List[Decision]:
    directory = directory or DEFAULT_DECISIONS_DIR
    path = directory / f"{_slug(target)}.json"
    if not path.exists():
        return []
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    return [Decision.from_dict(item) for item in data.get("decisions", [])]


# Item 28's CTF Progress integration - the stage a group's recon-only evidence maps to,
# used only to phrase a low-priority recon/enumeration decision's title, in the same
# order core/ctf/progress_engine.py already defines.
_RECON_CATEGORY_BY_EVIDENCE = {
    "TECHNOLOGY": (CATEGORY_WEB_ANALYSIS, "Web-facing technology detected"),
    "ENDPOINT": (CATEGORY_WEB_ANALYSIS, "Web endpoint discovered"),
    "SERVICE": (CATEGORY_ENUMERATION, "Open service discovered"),
    "PORT": (CATEGORY_ENUMERATION, "Open port discovered"),
}
_RECON_EVIDENCE_PRIORITY = ["TECHNOLOGY", "ENDPOINT", "SERVICE", "PORT"]

_TITLE_BY_CATEGORY = {
    CATEGORY_VULNERABILITY: "Review high-risk vulnerability on {target}",
    CATEGORY_SECRET: "Review exposed secret on {target}",
    CATEGORY_CREDENTIAL: "Review exposed credential on {target}",
    CATEGORY_PRIVILEGE: "Review privilege escalation indicator on {target}",
}


class DecisionEngine(object):
    """Item 23's core/decision/decision_engine.py - the pipeline orchestrator."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_decision_config()
        self.correlation = CorrelationEngine(self.config)
        self.scoring = ScoringEngine(self.config)
        self.priority = PriorityEngine(self.config)
        self.explanation = ExplanationEngine(self.config)
        self.actions = ActionPlanner(self.config)
        self.mitre_mapper = MitreMapper()
        self.rules = self._build_rules()

    def _build_rules(self) -> List[Any]:
        toggles = self.config.get("rules", {})
        rules: List[Any] = []
        if toggles.get("exposure", True):
            rules.append(ExposureRule())
        if toggles.get("vulnerability", True):
            rules.append(VulnerabilityRule())
        if toggles.get("secrets", True):
            rules.append(SecretRule())
        if toggles.get("privilege", True):
            rules.append(PrivilegeRule())
        if toggles.get("asset", True):
            rules.append(AssetRule())
        if toggles.get("correlation", True):
            rules.append(CorrelationRule())
        return rules

    def analyze(self, context: DecisionContext) -> List[Decision]:
        if not context.config:
            context.config = self.config
        if not self.config.get("enabled", True):
            return []

        groups = self.correlation.correlate(context)

        candidates: List[Decision] = []
        covered_asset_keys = set()
        for group in groups:
            decision = self._decision_for_group(group, context)
            if decision is not None:
                candidates.append(decision)
                covered_asset_keys.add(group.asset_key)

        if self.config.get("recon", {}).get("enabled", True):
            for group in groups:
                if group.asset_key in covered_asset_keys or group.asset_key == GLOBAL_ASSET_KEY:
                    continue
                recon_decision = self._recon_decision(group, context)
                if recon_decision is not None:
                    candidates.append(recon_decision)

        # Item 8/31 - highest score first, then item numbers assigned in that order so
        # D-001 always names the single most urgent thing to look at.
        candidates.sort(key=lambda decision: decision.score, reverse=True)
        for index, decision in enumerate(candidates, start=1):
            decision.id = f"D-{index:03d}"
        return candidates

    def _decision_for_group(self, group: AssetGroup, context: DecisionContext) -> Optional[Decision]:
        if not (group.vulnerabilities or group.secrets or group.privilege_indicators):
            return None

        matches = []
        for rule in self.rules:
            matches.extend(rule.evaluate(group, context))
        if not matches:
            return None

        risk_dim = self._risk_dimension(group, context)
        exposure_dim = self._exposure_dimension(group, context)
        confidence_dim = self._confidence_dimension(group)
        criticality_dim = self._criticality_dimension(group, context)

        score = self.scoring.score(risk_dim, exposure_dim, confidence_dim, criticality_dim)
        priority = self.priority.priority_for(score)
        category = self._category_for(group)
        action, detail = self.actions.plan(category)
        reasons = self.explanation.reasons_from_matches(matches)
        title = self._title_for(group, category, context)

        return Decision(
            id="D-000",
            title=title,
            category=category,
            priority=priority,
            confidence=confidence_dim / 100.0,
            score=score,
            reason=self.explanation.summarize(reasons, title),
            reasons=reasons,
            evidence_ids=self._evidence_ids(group, reasons),
            related_assets=[] if group.asset_key == GLOBAL_ASSET_KEY else [group.asset_key],
            mitre_techniques=self._mitre_techniques(group),
            next_action=action,
            next_action_detail=detail,
            metadata=self._metadata_for(group),
        )

    def _recon_decision(self, group: AssetGroup, context: DecisionContext) -> Optional[Decision]:
        evidence_types = {item.type for item in group.evidence}
        matched_type = next((t for t in _RECON_EVIDENCE_PRIORITY if t in evidence_types), None)
        if matched_type is None:
            return None

        category, description_prefix = _RECON_CATEGORY_BY_EVIDENCE[matched_type]
        description = f"{description_prefix} on {group.asset_key}"
        action, detail = self.actions.plan(category)

        exposure_dim = self._exposure_dimension(group, context)
        criticality_dim = self._criticality_dimension(group, context)
        confidence_dim = 60.0  # Recon-level evidence, no scored finding to average yet.
        risk_dim = 15.0  # Low baseline - nothing confirmed risky, only worth enumerating.

        score = self.scoring.score(risk_dim, exposure_dim, confidence_dim, criticality_dim)
        priority = self.priority.priority_for(score)
        reason = DecisionReason(
            rule_id="R000", description=description, evidence_ids=[item.id for item in group.evidence], contribution=score
        )

        return Decision(
            id="D-000",
            title=description,
            category=category,
            priority=priority,
            confidence=confidence_dim / 100.0,
            score=score,
            reason=description,
            reasons=[reason],
            evidence_ids=[item.id for item in group.evidence],
            related_assets=[group.asset_key],
            next_action=action,
            next_action_detail=detail,
        )

    def _risk_dimension(self, group: AssetGroup, context: DecisionContext) -> float:
        scores = category_risk_scores(group)
        base = max(scores.values(), default=0)
        bonus = correlation_bonus(group, context.config)
        return min(100, base + bonus)

    def _exposure_dimension(self, group: AssetGroup, context: DecisionContext) -> float:
        if group.asset is not None:
            return group.asset.exposure
        return context.config.get("scoring", {}).get("default_exposure", 50)

    def _criticality_dimension(self, group: AssetGroup, context: DecisionContext) -> float:
        if group.asset is not None:
            return group.asset.criticality
        return context.config.get("scoring", {}).get("default_criticality", 30)

    def _confidence_dimension(self, group: AssetGroup) -> float:
        confidences = (
            [match.confidence for match in group.vulnerabilities]
            + [secret.confidence for secret in group.secrets]
            + [indicator.confidence for indicator in group.privilege_indicators]
        )
        if not confidences:
            return 0.0
        return (sum(confidences) / len(confidences)) * 100

    def _category_for(self, group: AssetGroup) -> str:
        if group.vulnerabilities:
            return CATEGORY_VULNERABILITY
        if group.secrets:
            if any(secret.type == "CREDENTIAL_PAIR" for secret in group.secrets):
                return CATEGORY_CREDENTIAL
            return CATEGORY_SECRET
        if group.privilege_indicators:
            if any(indicator.category == "CREDENTIAL" for indicator in group.privilege_indicators):
                return CATEGORY_CREDENTIAL
            return CATEGORY_PRIVILEGE
        return CATEGORY_MANUAL_REVIEW

    def _title_for(self, group: AssetGroup, category: str, context: DecisionContext) -> str:
        target_label = context.target if group.asset_key == GLOBAL_ASSET_KEY else group.asset_key
        template = _TITLE_BY_CATEGORY.get(category, "Review finding on {target}")
        return template.format(target=target_label)

    def _evidence_ids(self, group: AssetGroup, reasons: List[DecisionReason]) -> List[str]:
        """Item 3/10's mixed evidence-id examples ("E-012, V-004" / "E-021, S-004,
        V-002") - references both real Evidence chain ids and the originating record's
        own id (Secret.id, PrivilegeIndicator.id, Vulnerability.cve_id)."""
        ids = set()
        for reason in reasons:
            ids.update(reason.evidence_ids)
        for secret in group.secrets:
            ids.add(secret.id)
        for indicator in group.privilege_indicators:
            ids.add(indicator.id)
        for match in group.vulnerabilities:
            ids.add(match.vulnerability.cve_id)
        return sorted(ids)

    def _mitre_techniques(self, group: AssetGroup) -> List[str]:
        techniques = set()
        for match in group.vulnerabilities:
            techniques.update(match.vulnerability.mitre_techniques)
        for indicator in group.privilege_indicators:
            techniques.update(ref.id for ref in indicator.mitre_techniques)
        if group.secrets and self.mitre_mapper.get("T1552") is not None:
            techniques.add("T1552")
        return sorted(techniques)

    def _metadata_for(self, group: AssetGroup) -> Dict[str, Any]:
        owasp_categories = set()
        for match in group.vulnerabilities:
            owasp_categories.update(match.vulnerability.owasp_categories)
        metadata: Dict[str, Any] = {}
        if owasp_categories:
            metadata["owasp_categories"] = sorted(owasp_categories)
        return metadata
