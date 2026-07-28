from __future__ import annotations

from typing import Dict, List, Set

from core.pipeline import AnalyzerStep


class DependencyManager:
    """Resolves analyzer run order from declared dependencies and tracks which steps
    are unavailable (disabled or failed) so dependents can be cascade-skipped."""

    def __init__(self, steps: List[AnalyzerStep]) -> None:
        self._steps_by_name = {step.name: step for step in steps}
        self._order = self._topological_order(steps)
        self._unavailable: Set[str] = set()

    def ordered_steps(self) -> List[AnalyzerStep]:
        return [self._steps_by_name[name] for name in self._order]

    def is_available(self, step: AnalyzerStep) -> bool:
        return all(dep not in self._unavailable for dep in step.depends_on)

    def mark_unavailable(self, name: str) -> None:
        self._unavailable.add(name)

    def _topological_order(self, steps: List[AnalyzerStep]) -> List[str]:
        names = [step.name for step in steps]
        known = set(names)
        for step in steps:
            for dep in step.depends_on:
                if dep not in known:
                    raise ValueError(f"Analyzer step '{step.name}' depends on unknown step '{dep}'")

        in_degree: Dict[str, int] = {name: 0 for name in names}
        dependents: Dict[str, List[str]] = {name: [] for name in names}
        for step in steps:
            in_degree[step.name] = len(step.depends_on)
            for dep in step.depends_on:
                dependents[dep].append(step.name)

        # Stable Kahn's algorithm: always pick the earliest-declared ready step so that,
        # given the light dependency set this pipeline declares, output order matches
        # declaration order (and therefore today's legacy progress-stage order).
        ready = [name for name in names if in_degree[name] == 0]
        ordered: List[str] = []
        while ready:
            ready.sort(key=names.index)
            current = ready.pop(0)
            ordered.append(current)
            for dependent in dependents[current]:
                in_degree[dependent] -= 1
                if in_degree[dependent] == 0:
                    ready.append(dependent)

        if len(ordered) != len(names):
            remaining = known - set(ordered)
            raise ValueError(f"Cyclic analyzer dependency detected among: {sorted(remaining)}")

        return ordered
