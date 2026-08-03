"""Ders 44's Workflow Manager - the single object the CLI (item 13) talks to.

Owns everything WorkflowEngine itself doesn't: loading config/workflow.yaml, running
pre-flight validation (item 10), building a fresh WorkflowState/WorkflowContext (or
restoring one from a checkpoint, item 8), wiring the event bus to the logger (item 15),
persisting a checkpoint after every step transition, and the cross-process cancel
sentinel (item 12/13) `workflow cancel` writes and a running `workflow run` polls.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from core.workflow.workflow_context import WorkflowContext
from core.workflow.workflow_engine import WorkflowEngine
from core.workflow.workflow_events import EventBus
from core.workflow.workflow_executor import WorkflowExecutor
from core.workflow.workflow_logger import WorkflowLogger
from core.workflow.workflow_scheduler import load_step_definitions
from core.workflow.workflow_state import (
    STATUS_NOT_STARTED,
    STATUS_RUNNING,
    StepState,
    WorkflowState,
    utc_now_iso,
)
from core.workflow.workflow_validator import ValidationIssue, WorkflowValidator

WORKFLOW_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "workflow.yaml"
DEFAULT_CHECKPOINT_DIR = Path(__file__).resolve().parents[2] / "data" / "workflow" / "checkpoints"

# Ders 45 item 6 - sentinel meaning "resolve a real PluginManager lazily, gated by
# config/config.yaml's plugins.enabled (the same toggle scanners/scanner.Scanner already
# checks)". Passing an explicit PluginManager (or None, to force plugin hooks off) to
# WorkflowManager's constructor overrides this.
_AUTO_RESOLVE_PLUGIN_MANAGER = object()


def load_workflow_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/workflow.yaml - same resilience convention every prior ders' loader
    already uses: a missing file/key degrades to `{}` / `.get(..., default)`."""
    resolved_path = path or WORKFLOW_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    return data.get("workflow", data)


def _slug(target: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_.-]+", "_", target).strip("_") or "target"


class WorkflowValidationError(Exception):
    def __init__(self, issues: List[ValidationIssue]) -> None:
        self.issues = issues
        super().__init__("; ".join(issue.message for issue in issues))


class WorkflowManager(object):
    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        checkpoint_dir: Optional[Path] = None,
        log_path: Optional[Path] = None,
        executor: Optional[Any] = None,
        plugin_manager: Any = _AUTO_RESOLVE_PLUGIN_MANAGER,
    ) -> None:
        self.config = config if config is not None else load_workflow_config()
        self.checkpoint_dir = checkpoint_dir or DEFAULT_CHECKPOINT_DIR
        self.logger = WorkflowLogger(path=log_path, enabled=self.config.get("logging", True))
        self.validator = WorkflowValidator(self.config)
        self._checkpoint_lock = threading.Lock()
        self._active_engine: Optional[WorkflowEngine] = None
        # Dependency-injectable so tests (and any future non-web workflow) can swap in a
        # fake step executor without a real network scan; defaults to
        # core/workflow/workflow_executor.WorkflowExecutor in WorkflowEngine itself.
        self._executor = executor
        self._plugin_manager = plugin_manager

    def _resolve_plugin_manager(self) -> Optional[Any]:
        """Ders 45 item 6/17 - lazily builds a real PluginManager unless the caller
        already provided one (or explicitly passed `None` to disable plugin hooks, e.g.
        in tests). Wrapped so a broken plugin subsystem can never break a workflow run -
        item 17's "Hatalar izole edilir" applies to the plugin engine itself, not only to
        an individual plugin's run()."""
        if self._plugin_manager is not _AUTO_RESOLVE_PLUGIN_MANAGER:
            return self._plugin_manager
        try:
            from core.config_loader import load_config
            from plugins.manager import PluginManager

            if not load_config().plugins.enabled:
                return None
            manager = PluginManager()
            manager.load_plugins()
            return manager
        except Exception:
            return None

    # -- Checkpoint storage (item 8) -------------------------------------------------
    def _checkpoint_path(self, target: str) -> Path:
        return self.checkpoint_dir / f"{_slug(target)}.json"

    def _cancel_sentinel_path(self, target: str) -> Path:
        return self.checkpoint_dir / f"{_slug(target)}.cancel"

    def load_checkpoint(self, target: str) -> Optional[Dict[str, Any]]:
        path = self._checkpoint_path(target)
        if not path.exists():
            return None
        try:
            with path.open("r", encoding="utf-8") as handle:
                return json.load(handle)
        except (json.JSONDecodeError, OSError):
            return None

    def save_checkpoint(self, target: str, state: WorkflowState, context: WorkflowContext) -> Optional[Path]:
        if not self.config.get("checkpoint", True):
            return None
        payload = {
            "workflow_id": state.workflow_id,
            "target": target,
            "state": state.to_dict(),
            "scan_result": context.metadata.get("scan_result"),
            "job_target_host": context.metadata.get("job_target_host"),
            "job_target_url": context.metadata.get("job_target_url"),
            "configuration": context.configuration,
            "updated_at": utc_now_iso(),
        }
        with self._checkpoint_lock:
            self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
            path = self._checkpoint_path(target)
            with path.open("w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False, default=str)
        return path

    def latest_target(self) -> Optional[str]:
        """Resolves the target for a `workflow status`/`resume`/`cancel` invoked
        without an explicit target - the most recently updated checkpoint, the same
        "defaults to latest" convention Ders 41's `ctf chain`/`ctf flags` already use."""
        if not self.checkpoint_dir.exists():
            return None
        best_target: Optional[str] = None
        best_updated_at = ""
        for path in self.checkpoint_dir.glob("*.json"):
            try:
                with path.open("r", encoding="utf-8") as handle:
                    data = json.load(handle)
            except (json.JSONDecodeError, OSError):
                continue
            updated_at = data.get("updated_at", "")
            if updated_at >= best_updated_at:
                best_updated_at = updated_at
                best_target = data.get("target")
        return best_target

    def status(self, target: str) -> Optional[WorkflowState]:
        """Item 13's `workflow status`."""
        checkpoint = self.load_checkpoint(target)
        if checkpoint is None:
            return None
        return WorkflowState.from_dict(checkpoint["state"])

    # -- Cross-process cancellation (item 12/13) --------------------------------------
    def request_cancel(self, target: str) -> bool:
        """Item 13's `workflow cancel`. Returns False if no checkpoint for this target
        exists at all (nothing to cancel)."""
        if self.load_checkpoint(target) is None:
            return False
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        self._cancel_sentinel_path(target).write_text(utc_now_iso(), encoding="utf-8")
        if self._active_engine is not None:
            self._active_engine.cancel()
        return True

    def _cancel_requested(self, target: str) -> bool:
        return self._cancel_sentinel_path(target).exists()

    def _clear_cancel_sentinel(self, target: str) -> None:
        sentinel = self._cancel_sentinel_path(target)
        if sentinel.exists():
            sentinel.unlink()

    # -- Building/restoring a run ------------------------------------------------------
    def _new_workflow_id(self) -> str:
        return f"WF-{datetime.now(timezone.utc):%Y%m%d%H%M%S}"

    def _build_state(self, workflow_id: str, target: str) -> WorkflowState:
        steps = {
            step.id: StepState(id=step.id, name=step.name) for step in load_step_definitions(self.config)
        }
        return WorkflowState(workflow_id=workflow_id, target=target, steps=steps)

    def _prepare_run(
        self, target: str, configuration: Dict[str, Any], resume: bool
    ) -> Tuple[WorkflowState, WorkflowContext]:
        checkpoint = self.load_checkpoint(target) if resume else None
        if checkpoint is not None:
            state = WorkflowState.from_dict(checkpoint["state"])
            for step_state in state.steps.values():
                if step_state.status == STATUS_RUNNING:
                    # An interrupted run left this mid-flight - item 8's resume treats
                    # it as never having started so it's attempted fresh.
                    step_state.status = STATUS_NOT_STARTED
                    step_state.started_at = None
            merged_configuration = {**checkpoint.get("configuration", {}), **configuration}
            context = WorkflowContext(target=target, configuration=merged_configuration)
            context.metadata["workflow_id"] = state.workflow_id
            if checkpoint.get("scan_result") is not None:
                context.metadata["scan_result"] = checkpoint["scan_result"]
                context.metadata["job_target_host"] = checkpoint.get("job_target_host", target)
                context.metadata["job_target_url"] = checkpoint.get("job_target_url", target)
            return state, context

        workflow_id = self._new_workflow_id()
        state = self._build_state(workflow_id, target)
        context = WorkflowContext(target=target, configuration=configuration)
        context.metadata["workflow_id"] = workflow_id
        return state, context

    def run(
        self, target: str, configuration: Optional[Dict[str, Any]] = None, resume: bool = False
    ) -> Tuple[WorkflowState, WorkflowContext]:
        configuration = configuration or {}
        output_dir = Path(configuration.get("report_dir", "reports"))

        issues = self.validator.validate(output_dir)
        if WorkflowValidator.has_errors(issues):
            raise WorkflowValidationError(issues)

        self._clear_cancel_sentinel(target)
        state, context = self._prepare_run(target, configuration, resume)

        event_bus = EventBus()
        event_bus.subscribe(self.logger.on_event)
        event_bus.subscribe(lambda event: self.save_checkpoint(target, state, context))

        plugin_manager = self._resolve_plugin_manager()
        executor = self._executor or WorkflowExecutor(self.config, plugin_manager=plugin_manager)

        self._safe_run_hook(
            plugin_manager, "on_workflow_started", {"workflow_id": state.workflow_id, "target": target}
        )

        engine = WorkflowEngine(
            config=self.config,
            executor=executor,
            event_bus=event_bus,
            cancel_check=lambda: self._cancel_requested(target),
        )
        self._active_engine = engine
        try:
            state = engine.run(context, state)
        finally:
            self._active_engine = None
            self.save_checkpoint(target, state, context)
            self._clear_cancel_sentinel(target)

        self._safe_run_hook(
            plugin_manager,
            "on_workflow_finished",
            {
                "workflow_id": state.workflow_id,
                "target": target,
                "status": state.status,
                "summary": state.summary(),
            },
        )

        return state, context

    @staticmethod
    def _safe_run_hook(plugin_manager: Optional[Any], hook_name: str, payload: Dict[str, Any]) -> None:
        """Ders 45 item 17 - isolates a plugin_manager.run_hook() failure from the
        workflow run itself, same defensive boundary workflow_executor.WorkflowExecutor.
        _fire_plugin_hook() applies for the decision/report hooks."""
        if plugin_manager is None:
            return
        try:
            plugin_manager.run_hook(hook_name, payload)
        except Exception as error:  # pragma: no cover - defensive path
            from core.logger import warning as log_warning

            log_warning(f"Plugin hook {hook_name!r} raised and was ignored: {error}")
