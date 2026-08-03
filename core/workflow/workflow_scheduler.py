"""Ders 44 items 4/5/6 - the Step Registry & Scheduler.

Owns the ordered list of workflow steps and their dependency graph (item 5), and answers
one question for workflow_engine.py's run loop: "which NOT_STARTED steps are ready to
run right now?". Steps whose dependencies are all satisfied *and* who share no
dependency relationship with each other come back together, which is exactly the set
workflow_engine.py hands to a thread pool for item 6's parallel execution.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from core.workflow.workflow_state import STATUS_CANCELLED, STATUS_FAILED, STATUS_NOT_STARTED, WorkflowState


@dataclass
class StepDefinition(object):
    id: str
    name: str
    requires: List[str] = field(default_factory=list)
    retryable: bool = True
    timeout_key: Optional[str] = None


# Item 4's initial nine steps, item 5's dependency graph. Recon is the only step that
# ever touches the network; everything after it is a cheap, local, deterministic
# computation over whatever Recon already collected - see workflow_executor.py.
DEFAULT_STEP_DEFINITIONS: List[Dict[str, Any]] = [
    {"id": "recon", "name": "Recon", "requires": [], "timeout_key": "recon"},
    {
        "id": "asset_discovery",
        "name": "Asset Discovery",
        "requires": ["recon"],
        "timeout_key": "asset_discovery",
    },
    {
        "id": "technology_detection",
        "name": "Technology Detection",
        "requires": ["asset_discovery"],
        "timeout_key": "technology",
    },
    {
        "id": "web_enumeration",
        "name": "Web Enumeration",
        "requires": ["asset_discovery"],
        "timeout_key": "web",
    },
    {
        "id": "secret_intelligence",
        "name": "Secret Intelligence",
        "requires": ["asset_discovery"],
        "timeout_key": "secrets",
    },
    {
        "id": "vulnerability_correlation",
        "name": "Vulnerability Correlation",
        "requires": ["asset_discovery"],
        "timeout_key": "vulnerability",
    },
    {
        "id": "privilege_intelligence",
        "name": "Privilege Intelligence",
        "requires": [],
        "retryable": False,
        "timeout_key": "privilege",
    },
    {
        "id": "decision_engine",
        "name": "Decision Engine",
        "requires": ["secret_intelligence", "vulnerability_correlation", "privilege_intelligence"],
        "timeout_key": "decision",
    },
    {
        "id": "report_generation",
        "name": "Report Generation",
        "requires": ["decision_engine"],
        "timeout_key": "report",
    },
]


def load_step_definitions(config: Optional[Dict[str, Any]] = None) -> List[StepDefinition]:
    """Item 4's "Bu liste YAML ile değiştirilebilir olacak" - `config/workflow.yaml`'s
    `steps:` list, if present, replaces the Python default wholesale; otherwise the
    defaults above are used, same resilience convention every prior ders' config
    already follows."""
    raw_steps = (config or {}).get("steps") or DEFAULT_STEP_DEFINITIONS
    return [
        StepDefinition(
            id=raw["id"],
            name=raw.get("name", raw["id"]),
            requires=list(raw.get("requires", [])),
            retryable=raw.get("retryable", True),
            timeout_key=raw.get("timeout_key", raw["id"]),
        )
        for raw in raw_steps
    ]


class WorkflowScheduler(object):
    def __init__(self, steps: List[StepDefinition]) -> None:
        self.steps = steps
        self._by_id = {step.id: step for step in steps}

    def get(self, step_id: str) -> StepDefinition:
        return self._by_id[step_id]

    def ready_steps(self, state: WorkflowState) -> List[StepDefinition]:
        """Every NOT_STARTED step whose dependencies have all reached a
        satisfiable status (COMPLETED or SKIPPED, item 5) - possibly more than one at
        once, which is item 6's parallel-execution opportunity."""
        ready = []
        for step in self.steps:
            step_state = state.steps.get(step.id)
            if step_state is None or step_state.status != STATUS_NOT_STARTED:
                continue
            if self._dependencies_satisfied(step, state):
                ready.append(step)
        return ready

    def blocked_steps(self, state: WorkflowState) -> List[StepDefinition]:
        """NOT_STARTED steps that can never become ready because a dependency
        permanently failed or was cancelled - item 5's "eksik bağımlılık varsa ilgili
        adımı başlatmayacak"."""
        blocked = []
        for step in self.steps:
            step_state = state.steps.get(step.id)
            if step_state is None or step_state.status != STATUS_NOT_STARTED:
                continue
            if self._dependency_failed(step, state):
                blocked.append(step)
        return blocked

    def _dependencies_satisfied(self, step: StepDefinition, state: WorkflowState) -> bool:
        from core.workflow.workflow_state import SATISFIABLE_STATUSES

        return all(state.steps[dep].status in SATISFIABLE_STATUSES for dep in step.requires)

    def _dependency_failed(self, step: StepDefinition, state: WorkflowState) -> bool:
        return any(state.steps[dep].status in (STATUS_FAILED, STATUS_CANCELLED) for dep in step.requires)
