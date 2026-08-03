import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_context import WorkflowContext
from core.workflow.workflow_engine import WorkflowEngine
from core.workflow.workflow_executor import StepResult, WorkflowStepError
from core.workflow.workflow_state import StepState, WorkflowState


class ScriptedExecutor(object):
    """A fake step executor: `scripts[step_id]` is a list of either a StepResult to
    return, or an Exception instance to raise, one per call - lets tests script exactly
    how many times a step should fail before (or instead of) succeeding, without a real
    engine/network call."""

    def __init__(self, scripts):
        self.scripts = {step_id: list(actions) for step_id, actions in scripts.items()}
        self.calls = []

    def execute(self, step_id, context):
        self.calls.append(step_id)
        script = self.scripts.get(step_id)
        if not script:
            return StepResult()
        action = script.pop(0)
        if isinstance(action, Exception):
            raise action
        if callable(action):
            return action(context)
        return action


def _state(step_ids):
    return WorkflowState(
        workflow_id="WF-TEST",
        target="example.com",
        steps={sid: StepState(id=sid, name=sid) for sid in step_ids},
    )


def _single_step_config(**overrides):
    config = {
        "steps": [{"id": "a", "name": "Step A", "requires": []}],
        "retry": {"enabled": True, "attempts": 3, "delay_seconds": 0},
        "timeout": {"enabled": False},
        "parallel_execution": False,
    }
    config.update(overrides)
    return config


def test_step_succeeds_after_transient_failures_within_retry_budget():
    """Ders 44 item 7 - a transient failure is retried, not fatal."""
    executor = ScriptedExecutor({"a": [WorkflowStepError("boom"), WorkflowStepError("boom"), StepResult()]})
    engine = WorkflowEngine(config=_single_step_config(), executor=executor, sleep_fn=lambda seconds: None)
    state = engine.run(WorkflowContext(target="example.com"), _state(["a"]))

    assert state.steps["a"].status == "COMPLETED"
    assert state.steps["a"].attempts == 3
    assert state.status == "COMPLETED"


def test_step_fails_after_exhausting_retry_attempts():
    executor = ScriptedExecutor({"a": [WorkflowStepError("x")] * 5})
    engine = WorkflowEngine(config=_single_step_config(), executor=executor, sleep_fn=lambda seconds: None)
    state = engine.run(WorkflowContext(target="example.com"), _state(["a"]))

    assert state.steps["a"].status == "FAILED"
    assert state.steps["a"].attempts == 3  # capped at retry.attempts, not len(script)
    assert state.steps["a"].error == "x"
    assert state.status == "FAILED"


def test_non_retryable_step_only_attempts_once():
    config = _single_step_config(steps=[{"id": "a", "name": "Step A", "requires": [], "retryable": False}])
    executor = ScriptedExecutor({"a": [WorkflowStepError("x"), StepResult()]})
    engine = WorkflowEngine(config=config, executor=executor, sleep_fn=lambda seconds: None)
    state = engine.run(WorkflowContext(target="example.com"), _state(["a"]))

    assert state.steps["a"].status == "FAILED"
    assert state.steps["a"].attempts == 1


def test_step_exceeding_its_timeout_is_marked_failed():
    """Ders 44 item 11."""

    def _slow(context):
        time.sleep(0.3)
        return StepResult()

    executor = ScriptedExecutor({"a": [_slow]})
    config = _single_step_config(timeout={"enabled": True, "default_seconds": 0.05}, retry={"enabled": False})
    engine = WorkflowEngine(config=config, executor=executor, sleep_fn=lambda seconds: None)
    state = engine.run(WorkflowContext(target="example.com"), _state(["a"]))

    assert state.steps["a"].status == "FAILED"
    assert "timed out" in state.steps["a"].error


def test_skipped_step_does_not_fail_the_workflow():
    executor = ScriptedExecutor({"a": [StepResult(skipped=True, skip_reason="opt-in only")]})
    engine = WorkflowEngine(config=_single_step_config(), executor=executor, sleep_fn=lambda seconds: None)
    state = engine.run(WorkflowContext(target="example.com"), _state(["a"]))

    assert state.steps["a"].status == "SKIPPED"
    assert state.steps["a"].error == "opt-in only"
    assert state.status == "COMPLETED"


def test_cancel_marks_incomplete_steps_cancelled():
    """Ders 44 item 12 - CTRL+C/`workflow cancel` stops the run and preserves state for
    the steps that never got to run."""
    config = {
        "steps": [
            {"id": "a", "name": "Step A", "requires": []},
            {"id": "b", "name": "Step B", "requires": ["a"]},
        ],
        "retry": {"enabled": False},
        "timeout": {"enabled": False},
        "parallel_execution": False,
    }
    engine = WorkflowEngine(config=config, sleep_fn=lambda seconds: None)

    def _complete_then_cancel(context):
        engine.cancel()
        return StepResult()

    executor = ScriptedExecutor({"a": [_complete_then_cancel]})
    engine.executor = executor

    state = engine.run(WorkflowContext(target="example.com"), _state(["a", "b"]))

    assert state.steps["a"].status == "COMPLETED"
    assert state.steps["b"].status == "CANCELLED"
    assert state.status == "CANCELLED"
    assert "b" not in executor.calls
