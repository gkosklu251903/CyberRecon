"""Ders 44 item 4 - the nine Workflow Step handlers.

Every method here has the same shape: read whatever an earlier step already put on
`context`, do one unit of safe, read-only analysis work, write its output back onto
`context`, and return a StepResult. Safety boundary (repeated from every engine this
module calls): nothing here runs an exploit, escalates privilege, or changes state on
the target - it only reads and correlates what CyberRecon's existing engines already
know how to read and correlate.

Recon is the only step that ever touches the network. Every step after it is a cheap,
local, deterministic computation over whatever Recon collected - that's what makes
`workflow resume` (item 8) meaningful: a resumed run skips re-scanning the network and
just recomputes steps 2-9 from the checkpointed scan result.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from core.attack_surface.surface_engine import AttackSurfaceEngine
from core.config_loader import load_config
from core.ctf.evidence_manager import EvidenceManager
from core.decision.decision_context import DecisionContext
from core.decision.decision_engine import DecisionEngine
from core.logger import set_level
from core.logger import warning as log_warning
from core.orchestrator.scan_orchestrator import ScanOrchestrator
from core.privilege.privilege_engine import PrivilegeEngine
from core.secrets.secret_engine import SecretIntelligenceEngine
from core.vulnerability.vulnerability_engine import VulnerabilityEngine
from core.workflow.workflow_context import WorkflowContext
from models.secret import Secret
from reporting.renderers.html_renderer import HTMLRenderer
from reporting.renderers.json_renderer import JSONRenderer
from reporting.renderers.pdf_renderer import PDFRenderer
from reporting.report_model import Report
from scanners.scanner import Scanner

REPORT_RENDERERS = {"json": JSONRenderer, "html": HTMLRenderer, "pdf": PDFRenderer}


class WorkflowStepError(RuntimeError):
    """Raised by a step handler for a failure workflow_engine.py should record as
    FAILED (and retry, if the step is retryable, item 7)."""


@dataclass
class StepResult(object):
    warnings: List[str] = field(default_factory=list)
    skipped: bool = False
    skip_reason: Optional[str] = None


def _parse_ports(value: str) -> Optional[List[int]]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    ports: List[int] = []
    for item in items:
        try:
            port = int(item)
            if 1 <= port <= 65535:
                ports.append(port)
        except ValueError:
            continue
    return ports or None


class WorkflowExecutor(object):
    def __init__(self, config: Optional[Dict[str, Any]] = None, plugin_manager: Optional[Any] = None) -> None:
        self.config = config or {}
        # Ders 45 item 6 - optional; None means "no plugins loaded/enabled", in which
        # case _fire_plugin_hook() below is a no-op. Wired in by
        # core/workflow/workflow_manager.WorkflowManager.run().
        self.plugin_manager = plugin_manager

    def _fire_plugin_hook(self, hook_name: str, payload: Dict[str, Any]) -> None:
        # Ders 45 item 17 - a broken plugin hook must never fail the workflow step that
        # triggered it. plugins.manager.PluginManager.run_hook already isolates errors
        # per individual plugin; this is the outer layer for a plugin_manager that isn't
        # that real class (a test double, or a future alternative implementation).
        if self.plugin_manager is None:
            return
        try:
            self.plugin_manager.run_hook(hook_name, payload)
        except Exception as error:  # pragma: no cover - defensive path
            log_warning(f"Plugin hook {hook_name!r} raised and was ignored: {error}")

    def execute(self, step_id: str, context: WorkflowContext) -> StepResult:
        handler = getattr(self, f"_run_{step_id}", None)
        if handler is None:
            raise WorkflowStepError(f"No handler registered for step {step_id!r}.")
        return handler(context)

    # -- Step 1: Recon --------------------------------------------------------------
    def _run_recon(self, context: WorkflowContext) -> StepResult:
        if context.metadata.get("scan_result") is not None:
            return StepResult(warnings=["Reused checkpointed scan result - no re-scan performed (resume)."])

        app_config = load_config()
        set_level(app_config.logging.level)

        orchestrator = ScanOrchestrator()
        scan_id, jobs, rejected = orchestrator.prepare([context.target])
        if not jobs:
            reason = rejected[0]["reason"] if rejected else "invalid target"
            raise WorkflowStepError(f"Cannot assess {context.target!r}: {reason}")
        job_target = jobs[0].target

        ports = context.configuration.get("ports", "")
        port_range = context.configuration.get("port_range", "")
        result = Scanner(app_config).scan(
            job_target.url,
            ports=_parse_ports(ports) if ports else None,
            port_range=port_range or None,
            scan_id=scan_id,
        )

        context.metadata["job_target_host"] = job_target.host
        context.metadata["job_target_url"] = job_target.url
        context.metadata["scan_result"] = result
        return StepResult()

    # -- Step 2: Asset Discovery -----------------------------------------------------
    def _run_asset_discovery(self, context: WorkflowContext) -> StepResult:
        result = context.metadata["scan_result"]
        host = context.metadata["job_target_host"]
        attack_surface = AttackSurfaceEngine().build(target=host, graph=result.get("graph", {}))
        context.metadata["attack_surface"] = attack_surface
        context.assets = attack_surface.assets
        if not context.assets:
            return StepResult(warnings=["No assets discovered."])
        return StepResult()

    # -- Step 3: Technology Detection -------------------------------------------------
    def _run_technology_detection(self, context: WorkflowContext) -> StepResult:
        # Ders 38's AttackSurfaceEngine already runs technology detection while building
        # the graph (Recon/Asset Discovery) - this step's job is to surface that result
        # as its own tracked stage (item 4/14's dashboard entry), not detect it twice.
        technologies = sorted({tech for asset in context.assets for tech in asset.technologies})
        context.metadata["technologies"] = technologies
        if not technologies:
            return StepResult(warnings=["No technologies detected."])
        return StepResult()

    # -- Step 4: Web Enumeration -------------------------------------------------------
    def _run_web_enumeration(self, context: WorkflowContext) -> StepResult:
        # Same rationale as Technology Detection - Ders 38's AttackSurfaceEngine already
        # enumerated web apps/APIs/endpoints while building the graph.
        web_assets = [asset for asset in context.assets if asset.type in ("WEB_APP", "API", "ENDPOINT")]
        context.metadata["web_assets"] = [asset.value for asset in web_assets]
        if not web_assets:
            return StepResult(warnings=["No web applications/endpoints discovered."])
        return StepResult()

    # -- Step 5: Secret Intelligence ---------------------------------------------------
    def _run_secret_intelligence(self, context: WorkflowContext) -> StepResult:
        result = context.metadata["scan_result"]
        attack_surface = context.metadata["attack_surface"]
        secret_intelligence = SecretIntelligenceEngine().correlate_risk(
            result.get("secret_intelligence", {}), attack_surface
        )
        context.metadata["secret_intelligence"] = secret_intelligence
        context.secrets = [Secret.from_dict(entry) for entry in secret_intelligence.get("secrets", [])]
        if not context.secrets:
            return StepResult(warnings=["No potential secrets found."])
        return StepResult()

    # -- Step 6: Vulnerability Correlation ------------------------------------------------
    def _run_vulnerability_correlation(self, context: WorkflowContext) -> StepResult:
        result = context.metadata["scan_result"]
        attack_surface = context.metadata["attack_surface"]
        # Defaults to offline (local CVE cache only, item 14 of Ders 39) so a resumed
        # workflow (item 8) never needs the network for anything past Recon.
        offline = context.configuration.get("offline", True)
        context.vulnerabilities = VulnerabilityEngine().correlate_from_scan(
            attack_surface, result, offline=offline
        )
        if not context.vulnerabilities:
            return StepResult(warnings=["No potential CVE matches found."])
        return StepResult()

    # -- Step 7: Privilege Intelligence -----------------------------------------------------
    def _run_privilege_intelligence(self, context: WorkflowContext) -> StepResult:
        # Safety boundary (Ders 42/43's precedent): never probe the local machine, or
        # correlate privilege-escalation evidence, unless the caller explicitly opted in.
        # This is the one step a "safe analysis only" workflow does not run by default.
        privilege_evidence = context.configuration.get("privilege_evidence")
        local_privilege = context.configuration.get("local_privilege", False)
        if not privilege_evidence and not local_privilege:
            return StepResult(
                skipped=True, skip_reason="Opt-in only (--privilege-evidence/--local-privilege not set)."
            )

        engine = PrivilegeEngine()
        if privilege_evidence:
            evidence_path = Path(privilege_evidence)
            if not evidence_path.exists():
                raise WorkflowStepError(f"Evidence path not found: {evidence_path}")
            raw_evidence = (
                engine.load_evidence_directory(evidence_path)
                if evidence_path.is_dir()
                else engine.load_evidence_file(evidence_path)
            )
        else:
            raw_evidence = engine.collect_local()

        resolved_platform = engine.detect_platform(raw_evidence)
        attack_surface = context.metadata.get("attack_surface")
        host = context.metadata.get("job_target_host", context.target)
        context.privilege_indicators = engine.analyze(
            host, raw_evidence, platform=resolved_platform, attack_surface=attack_surface
        )
        if not context.privilege_indicators:
            return StepResult(warnings=["No privilege escalation indicators found."])
        return StepResult()

    # -- Step 8: Decision Engine -------------------------------------------------------------
    def _run_decision_engine(self, context: WorkflowContext) -> StepResult:
        result = context.metadata.get("scan_result", {})
        attack_surface = context.metadata.get("attack_surface")
        secret_intelligence = context.metadata.get("secret_intelligence", {})
        host = context.metadata.get("job_target_host", context.target)

        evidence_list = EvidenceManager().build(
            target=host,
            attack_surface=attack_surface,
            secret_intelligence=secret_intelligence,
            vulnerability_matches=[match.to_dict() for match in context.vulnerabilities],
            flag_candidates=result.get("flag_detection", {}).get("flags", []),
            privilege_indicators=[indicator.to_dict() for indicator in context.privilege_indicators] or None,
        )
        context.evidence = evidence_list

        decision_context = DecisionContext(
            target=host,
            assets=context.assets,
            evidence=evidence_list,
            vulnerabilities=context.vulnerabilities,
            secrets=context.secrets,
            privilege_indicators=context.privilege_indicators,
            attack_surface=attack_surface,
        )
        context.decisions = DecisionEngine().analyze(decision_context)
        for decision in context.decisions:
            self._fire_plugin_hook("on_decision_created", {"target": host, "decision": decision.to_dict()})
        if not context.decisions:
            return StepResult(warnings=["No decisions generated."])
        return StepResult()

    # -- Step 9: Report Generation -----------------------------------------------------------
    def _run_report_generation(self, context: WorkflowContext) -> StepResult:
        formats = context.configuration.get("report_formats") or ["json"]
        unknown = [fmt for fmt in formats if fmt not in REPORT_RENDERERS]
        if unknown:
            raise WorkflowStepError(f"Unknown report format(s): {', '.join(unknown)}.")

        host = context.metadata.get("job_target_host", context.target)
        url = context.metadata.get("job_target_url", context.target)
        scan_result = context.metadata.get("scan_result", {})
        minimal_report = {
            "target": host,
            "url": url,
            "http": {},
            "decision_engine": {},
            "security_posture": {},
            "decisions": {"items": [decision.to_dict() for decision in context.decisions]},
            # Ders 45 item 16 - Recon's own Scanner already ran any scan-time plugins
            # (Ders 35/36); surface their findings into this workflow's report too.
            "plugin_results": scan_result.get("plugin_results", []),
        }
        model = Report.from_scan_report(minimal_report)

        report_dir = Path(context.configuration.get("report_dir", "reports"))
        report_dir.mkdir(parents=True, exist_ok=True)
        base_name = f"workflow_{context.metadata.get('workflow_id', 'run')}"
        for fmt in formats:
            renderer = REPORT_RENDERERS[fmt]()
            output_path = report_dir / f"{base_name}.{renderer.extension}"
            renderer.save(model, output_path)
            context.reports[fmt] = str(output_path)
            self._fire_plugin_hook(
                "on_report_created", {"target": host, "format": fmt, "path": str(output_path)}
            )
        return StepResult()
