"""Ders 44's Workflow Engine - the run loop.

Repeatedly asks workflow_scheduler.py which steps are ready, runs each ready wavefront
(in parallel via a thread pool when more than one step is ready and item 6's
`parallel_execution` is enabled), retries transient failures (item 7), enforces a
per-step timeout (item 11), and emits a WorkflowEvent (item 9) for every transition so
workflow_logger.py and the terminal dashboard (item 14) stay in sync without either one
needing to know how the loop itself works.

Pipeline (item 22's shape, adapted from Ders 43's DecisionEngine pipeline):

    Ready steps -> Execute (retry + timeout) -> Update State -> Emit Events -> repeat
"""

from __future__ import annotations

import time
from concurrent.futures import Future, ThreadPoolExecutor
from threading import Lock
from typing import Any, Dict, List, Optional

from core.workflow.workflow_context import WorkflowContext
from core.workflow.workflow_events import (
    EVENT_STEP_COMPLETED,
    EVENT_STEP_FAILED,
    EVENT_STEP_RETRYING,
    EVENT_STEP_SKIPPED,
    EVENT_STEP_STARTED,
    EVENT_WORKFLOW_CANCELLED,
    EVENT_WORKFLOW_COMPLETED,
    EVENT_WORKFLOW_FAILED,
    EVENT_WORKFLOW_STARTED,
    EventBus,
    WorkflowEvent,
)
from core.workflow.workflow_executor import StepResult, WorkflowExecutor, WorkflowStepError
from core.workflow.workflow_scheduler import StepDefinition, WorkflowScheduler, load_step_definitions
from core.workflow.workflow_state import (
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_RUNNING,
    STATUS_SKIPPED,
    TERMINAL_STATUSES,
    WorkflowState,
    utc_now_iso,
)

DEFAULT_MAX_WORKERS = 4
DEFAULT_RETRY_ATTEMPTS = 3
DEFAULT_RETRY_DELAY_SECONDS = 2
DEFAULT_TIMEOUT_SECONDS = 300


class WorkflowCancelled(Exception):
    """Raised internally to unwind the run loop cleanly once cancel() is called."""


class WorkflowEngine(object):
    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        executor: Optional[WorkflowExecutor] = None,
        event_bus: Optional[EventBus] = None,
        sleep_fn=time.sleep,
        cancel_check=None,
    ) -> None:
        self.config = config or {}
        self.scheduler = WorkflowScheduler(load_step_definitions(self.config))
        self.executor = executor or WorkflowExecutor(self.config)
        self.event_bus = event_bus or EventBus()
        self._sleep = sleep_fn
        self._lock = Lock()
        self._cancel_requested = False
        # Item 13's `workflow cancel` runs as a *separate* CLI invocation/process from
        # `workflow run` - `cancel()` only reaches an engine in the same process (the
        # CTRL+C case, item 12). `cancel_check` is workflow_manager.py's cross-process
        # signal: a callable that polls a small sentinel file on disk, so a `workflow
        # cancel` from another terminal can still stop an in-flight run.
        self.cancel_check = cancel_check

        retry_config = self.config.get("retry", {})
        self.retry_enabled = retry_config.get("enabled", True)
        self.retry_attempts = retry_config.get("attempts", DEFAULT_RETRY_ATTEMPTS)
        self.retry_delay_seconds = retry_config.get("delay_seconds", DEFAULT_RETRY_DELAY_SECONDS)

        timeout_config = self.config.get("timeout", {})
        self.timeout_enabled = timeout_config.get("enabled", True)
        self.timeouts = timeout_config.get("steps", {})
        self.default_timeout_seconds = timeout_config.get("default_seconds", DEFAULT_TIMEOUT_SECONDS)

        self.parallel_enabled = self.config.get("parallel_execution", True)
        self.max_workers = self.config.get("max_workers", DEFAULT_MAX_WORKERS)

    def cancel(self) -> None:
        """Item 12 - CTRL+C safe stop. Thread-safe: may be called from a signal
        handler while `run()` is executing on another thread."""
        with self._lock:
            self._cancel_requested = True

    def run(self, context: WorkflowContext, state: WorkflowState) -> WorkflowState:
        state.status = STATUS_RUNNING
        state.started_at = state.started_at or utc_now_iso()
        self.event_bus.emit(
            WorkflowEvent(
                type=EVENT_WORKFLOW_STARTED, workflow_id=state.workflow_id, data={"target": state.target}
            )
        )

        try:
            self._run_loop(context, state)
        except (WorkflowCancelled, KeyboardInterrupt):
            self._cancel_incomplete_steps(state)
            state.status = STATUS_CANCELLED
            state.finished_at = utc_now_iso()
            self.event_bus.emit(WorkflowEvent(type=EVENT_WORKFLOW_CANCELLED, workflow_id=state.workflow_id))
            return state

        state.finished_at = utc_now_iso()
        summary = state.summary()
        if summary["failed_steps"] > 0:
            state.status = STATUS_FAILED
            self.event_bus.emit(
                WorkflowEvent(
                    type=EVENT_WORKFLOW_FAILED,
                    workflow_id=state.workflow_id,
                    message=f"{summary['failed_steps']} step(s) failed.",
                )
            )
        else:
            state.status = STATUS_COMPLETED
            self.event_bus.emit(WorkflowEvent(type=EVENT_WORKFLOW_COMPLETED, workflow_id=state.workflow_id))
        return state

    def _run_loop(self, context: WorkflowContext, state: WorkflowState) -> None:
        while True:
            self._raise_if_cancelled()

            pending = [
                step_state
                for step_state in state.steps.values()
                if step_state.status not in TERMINAL_STATUSES
            ]
            if not pending:
                return

            for step in self.scheduler.blocked_steps(state):
                self._mark_skipped(state, step, reason="A required dependency failed.")

            ready = self.scheduler.ready_steps(state)
            if not ready:
                # Nothing ready and nothing left pending-but-blocked to unblock this
                # tick means every remaining step is stuck (a config error, e.g. a step
                # requiring a step id that doesn't exist) - stop rather than spin.
                still_pending = [
                    step_state
                    for step_state in state.steps.values()
                    if step_state.status not in TERMINAL_STATUSES
                ]
                if still_pending:
                    for step_state in still_pending:
                        step_state.status = STATUS_FAILED
                        step_state.error = (
                            "Unresolvable dependency - workflow stopped to avoid an infinite loop."
                        )
                return

            self._run_wavefront(ready, context, state)

    def _run_wavefront(
        self, ready: List[StepDefinition], context: WorkflowContext, state: WorkflowState
    ) -> None:
        if self.parallel_enabled and len(ready) > 1:
            with ThreadPoolExecutor(max_workers=min(len(ready), self.max_workers)) as pool:
                futures: List[Future] = [pool.submit(self._run_step, step, context, state) for step in ready]
                for future in futures:
                    future.result()
        else:
            for step in ready:
                self._run_step(step, context, state)

    def _run_step(self, step: StepDefinition, context: WorkflowContext, state: WorkflowState) -> None:
        self._raise_if_cancelled()

        step_state = state.steps[step.id]
        with self._lock:
            step_state.status = STATUS_RUNNING
            step_state.started_at = utc_now_iso()
            state.current_step = step.id
        self.event_bus.emit(
            WorkflowEvent(
                type=EVENT_STEP_STARTED,
                workflow_id=state.workflow_id,
                step_id=step.id,
                data={"step_name": step.name},
            )
        )

        max_attempts = self.retry_attempts if (self.retry_enabled and step.retryable) else 1
        timeout_seconds = (
            self.timeouts.get(step.timeout_key, self.default_timeout_seconds)
            if self.timeout_enabled
            else None
        )

        last_error: Optional[str] = None
        for attempt in range(1, max_attempts + 1):
            step_state.attempts = attempt
            try:
                result = self._execute_with_timeout(step, context, timeout_seconds)
            except WorkflowStepError as error:
                last_error = str(error)
            except TimeoutError:
                last_error = f"Step timed out after {timeout_seconds}s."
            except Exception as error:  # noqa: BLE001 - a step's underlying engine can raise anything
                last_error = f"{type(error).__name__}: {error}"
            else:
                start = step_state.started_at
                finish = utc_now_iso()
                with self._lock:
                    step_state.finished_at = finish
                    step_state.duration_seconds = _elapsed_seconds(start, finish)
                    step_state.warnings = list(result.warnings)
                    if result.skipped:
                        step_state.status = STATUS_SKIPPED
                        step_state.error = result.skip_reason
                        self.event_bus.emit(
                            WorkflowEvent(
                                type=EVENT_STEP_SKIPPED,
                                workflow_id=state.workflow_id,
                                step_id=step.id,
                                message=result.skip_reason or "",
                                data={"step_name": step.name},
                            )
                        )
                    else:
                        step_state.status = STATUS_COMPLETED
                        self.event_bus.emit(
                            WorkflowEvent(
                                type=EVENT_STEP_COMPLETED,
                                workflow_id=state.workflow_id,
                                step_id=step.id,
                                data={"step_name": step.name},
                            )
                        )
                return

            if attempt < max_attempts:
                self.event_bus.emit(
                    WorkflowEvent(
                        type=EVENT_STEP_RETRYING,
                        workflow_id=state.workflow_id,
                        step_id=step.id,
                        message=last_error or "",
                        data={"step_name": step.name, "attempt": attempt + 1},
                    )
                )
                self._sleep(self.retry_delay_seconds)

        finish = utc_now_iso()
        with self._lock:
            step_state.status = STATUS_FAILED
            step_state.finished_at = finish
            step_state.duration_seconds = _elapsed_seconds(step_state.started_at, finish)
            step_state.error = last_error
        self.event_bus.emit(
            WorkflowEvent(
                type=EVENT_STEP_FAILED,
                workflow_id=state.workflow_id,
                step_id=step.id,
                message=last_error or "",
                data={"step_name": step.name},
            )
        )

    def _execute_with_timeout(
        self, step: StepDefinition, context: WorkflowContext, timeout_seconds: Optional[float]
    ) -> StepResult:
        if not timeout_seconds:
            return self.executor.execute(step.id, context)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(self.executor.execute, step.id, context)
            return future.result(timeout=timeout_seconds)

    def _mark_skipped(self, state: WorkflowState, step: StepDefinition, reason: str) -> None:
        step_state = state.steps[step.id]
        with self._lock:
            step_state.status = STATUS_SKIPPED
            step_state.error = reason
            step_state.started_at = step_state.started_at or utc_now_iso()
            step_state.finished_at = utc_now_iso()
        self.event_bus.emit(
            WorkflowEvent(
                type=EVENT_STEP_SKIPPED,
                workflow_id=state.workflow_id,
                step_id=step.id,
                message=reason,
                data={"step_name": step.name},
            )
        )

    def _cancel_incomplete_steps(self, state: WorkflowState) -> None:
        for step_state in state.steps.values():
            if step_state.status not in TERMINAL_STATUSES:
                step_state.status = STATUS_CANCELLED
                step_state.finished_at = utc_now_iso()

    def _raise_if_cancelled(self) -> None:
        with self._lock:
            requested = self._cancel_requested
        if requested or (self.cancel_check is not None and self.cancel_check()):
            raise WorkflowCancelled()


def _elapsed_seconds(started_at: Optional[str], finished_at: str) -> Optional[float]:
    if not started_at:
        return None
    from datetime import datetime

    return (datetime.fromisoformat(finished_at) - datetime.fromisoformat(started_at)).total_seconds()
