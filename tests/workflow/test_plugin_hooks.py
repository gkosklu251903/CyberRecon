import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_executor import StepResult
from core.workflow.workflow_manager import WorkflowManager

TARGET = "example.com"


class RecordingExecutor(object):
    def execute(self, step_id, context):
        if step_id == "recon":
            context.metadata["scan_result"] = {"graph": {}}
            context.metadata["job_target_host"] = context.target
            context.metadata["job_target_url"] = context.target
        return StepResult()


class RecordingPluginManager(object):
    def __init__(self):
        self.calls = []

    def run_hook(self, hook_name, *args, **kwargs):
        self.calls.append((hook_name, args[0] if args else None))


def _manager(tmp_path, plugin_manager):
    config = {
        "steps": [{"id": "recon", "name": "Recon", "requires": []}],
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
        executor=RecordingExecutor(),
        plugin_manager=plugin_manager,
    )


def test_workflow_started_and_finished_hooks_fire_with_matching_workflow_id(tmp_path):
    """Ders 45 item 6 - the two newest engines (Ders 44's WorkflowEngine) become
    plugin-observable without a plugin ever touching core/workflow/ directly."""
    plugin_manager = RecordingPluginManager()
    manager = _manager(tmp_path, plugin_manager)

    state, _ = manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")})

    hook_names = [name for name, _ in plugin_manager.calls]
    assert hook_names == ["on_workflow_started", "on_workflow_finished"]

    started_payload = plugin_manager.calls[0][1]
    finished_payload = plugin_manager.calls[1][1]
    assert started_payload["workflow_id"] == state.workflow_id == finished_payload["workflow_id"]
    assert finished_payload["status"] == "COMPLETED"


def test_no_plugin_manager_means_no_hook_calls_and_no_error(tmp_path):
    """`plugin_manager=None` must fully disable plugin hooks, not raise."""
    manager = _manager(tmp_path, None)
    state, _ = manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")})
    assert state.status == "COMPLETED"


def test_a_broken_plugin_manager_never_breaks_the_workflow(tmp_path):
    """Ders 45 item 17 - errors are isolated, even a completely broken PluginManager
    must not take the workflow down with it."""

    class _ExplodingPluginManager(object):
        def run_hook(self, *args, **kwargs):
            raise RuntimeError("plugin subsystem is on fire")

    manager = _manager(tmp_path, _ExplodingPluginManager())
    try:
        manager.run(TARGET, configuration={"report_dir": str(tmp_path / "reports")})
    except RuntimeError:
        raise AssertionError("a broken plugin hook must not propagate out of the workflow")
