import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_scheduler import (
    WorkflowScheduler,
    load_step_definitions,
)
from core.workflow.workflow_state import StepState, WorkflowState


def _state_for(steps):
    return WorkflowState(
        workflow_id="WF-TEST",
        target="example.com",
        steps={step.id: StepState(id=step.id, name=step.name) for step in steps},
    )


def test_default_step_definitions_load_with_correct_dependency_shape():
    """Ders 44 item 5's dependency graph, as declared in config/workflow.yaml's
    commented-out defaults / workflow_scheduler.DEFAULT_STEP_DEFINITIONS."""
    steps = load_step_definitions({})
    by_id = {step.id: step for step in steps}
    assert by_id["asset_discovery"].requires == ["recon"]
    assert by_id["technology_detection"].requires == ["asset_discovery"]
    assert by_id["decision_engine"].requires == [
        "secret_intelligence",
        "vulnerability_correlation",
        "privilege_intelligence",
    ]
    assert by_id["report_generation"].requires == ["decision_engine"]


def test_only_dependency_free_steps_are_ready_at_the_start():
    """recon and privilege_intelligence both declare no dependencies (item 5), so both
    are ready immediately - everything else waits on one of them."""
    steps = load_step_definitions({})
    state = _state_for(steps)
    ready_ids = {step.id for step in WorkflowScheduler(steps).ready_steps(state)}
    assert ready_ids == {"recon", "privilege_intelligence"}


def test_completing_asset_discovery_unlocks_its_independent_dependents_together():
    """Item 6's parallel-execution opportunity: once asset_discovery is COMPLETED,
    technology_detection/web_enumeration/secret_intelligence/vulnerability_correlation
    all become ready at once (no dependency relationship between them)."""
    steps = load_step_definitions({})
    state = _state_for(steps)
    state.steps["recon"].status = "COMPLETED"
    state.steps["asset_discovery"].status = "COMPLETED"
    state.steps["privilege_intelligence"].status = "SKIPPED"

    ready_ids = {step.id for step in WorkflowScheduler(steps).ready_steps(state)}
    assert ready_ids == {
        "technology_detection",
        "web_enumeration",
        "secret_intelligence",
        "vulnerability_correlation",
    }


def test_skipped_dependency_still_satisfies_a_dependent_step():
    """Item 5: a SKIPPED privilege_intelligence must not block decision_engine."""
    steps = load_step_definitions({})
    state = _state_for(steps)
    for step_id in ("recon", "asset_discovery", "secret_intelligence", "vulnerability_correlation"):
        state.steps[step_id].status = "COMPLETED"
    state.steps["privilege_intelligence"].status = "SKIPPED"

    ready_ids = {step.id for step in WorkflowScheduler(steps).ready_steps(state)}
    assert "decision_engine" in ready_ids


def test_failed_dependency_blocks_the_dependent_step():
    steps = load_step_definitions({})
    state = _state_for(steps)
    state.steps["recon"].status = "FAILED"

    scheduler = WorkflowScheduler(steps)
    blocked_ids = {step.id for step in scheduler.blocked_steps(state)}
    assert "asset_discovery" in blocked_ids
    ready_ids = {step.id for step in scheduler.ready_steps(state)}
    assert "asset_discovery" not in ready_ids


def test_yaml_step_override_replaces_the_python_defaults():
    """Item 4's "Bu liste YAML ile değiştirilebilir olacak"."""
    custom = {"steps": [{"id": "only_step", "name": "Only Step", "requires": []}]}
    steps = load_step_definitions(custom)
    assert [step.id for step in steps] == ["only_step"]
