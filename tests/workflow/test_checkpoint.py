import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_context import WorkflowContext
from core.workflow.workflow_executor import StepResult
from core.workflow.workflow_manager import WorkflowManager
from core.workflow.workflow_state import StepState, WorkflowState

TARGET = "example.com"


class RecordingExecutor(object):
    """Records which steps actually ran (so a resumed run can be checked for skipping
    Recon) and lets each step's behavior be scripted per test."""

    def __init__(self, behaviors=None):
        self.behaviors = behaviors or {}
        self.calls = []

    def execute(self, step_id, context):
        self.calls.append(step_id)
        behavior = self.behaviors.get(step_id)
        if behavior is not None:
            return behavior(context)
        if step_id == "recon":
            context.metadata["scan_result"] = {"graph": {}}
            context.metadata["job_target_host"] = context.target
            context.metadata["job_target_url"] = context.target
        return StepResult()


def _manager(tmp_path, executor=None):
    config = {
        "steps": [
            {"id": "recon", "name": "Recon", "requires": []},
            {"id": "asset_discovery", "name": "Asset Discovery", "requires": ["recon"]},
        ],
        "checkpoint": True,
        "logging": False,
        "retry": {"enabled": False},
        "timeout": {"enabled": False},
        "parallel_execution": False,
        "validation": {"dependencies": [], "config_files": []},
    }
    return WorkflowManager(
        config=config,
        checkpoint_dir=tmp_path / "checkpoints",
        log_path=tmp_path / "workflow.log",
        executor=executor or RecordingExecutor(),
    )


def test_a_completed_run_persists_a_loadable_checkpoint(tmp_path):
    manager = _manager(tmp_path)
    state, _ = manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")})

    assert state.status == "COMPLETED"
    loaded = manager.status(TARGET)
    assert loaded is not None
    assert loaded.workflow_id == state.workflow_id
    assert loaded.steps["recon"].status == "COMPLETED"


def test_resume_reuses_the_checkpointed_scan_result_and_skips_recon(tmp_path):
    executor = RecordingExecutor()
    manager = _manager(tmp_path, executor=executor)
    manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")})
    assert executor.calls.count("recon") == 1

    # Simulate an interrupted run: asset_discovery never got a chance to complete.
    checkpoint = manager.load_checkpoint(TARGET)
    checkpoint["state"]["steps"]["asset_discovery"]["status"] = "NOT_STARTED"
    checkpoint["state"]["status"] = "FAILED"
    manager._checkpoint_path(TARGET).write_text(json.dumps(checkpoint), encoding="utf-8")

    executor.calls.clear()
    state, context = manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")}, resume=True)

    assert "recon" not in executor.calls
    assert "asset_discovery" in executor.calls
    assert state.steps["recon"].status == "COMPLETED"
    assert context.metadata["scan_result"] == {"graph": {}}


def test_latest_target_resolves_the_most_recently_updated_checkpoint(tmp_path):
    manager = _manager(tmp_path)
    manager.run("first.example.com", configuration={"report_dir": str(tmp_path / "reports")})
    manager.run("second.example.com", configuration={"report_dir": str(tmp_path / "reports")})

    assert manager.latest_target() == "second.example.com"


def test_workflow_state_round_trips_through_to_dict_and_from_dict():
    state = WorkflowState(
        workflow_id="WF-1", target=TARGET, status="COMPLETED", steps={"a": StepState(id="a", name="A", status="COMPLETED", attempts=2)}
    )
    restored = WorkflowState.from_dict(state.to_dict())
    assert restored.workflow_id == "WF-1"
    assert restored.steps["a"].attempts == 2
    assert restored.steps["a"].status == "COMPLETED"
