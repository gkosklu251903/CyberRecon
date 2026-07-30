from __future__ import annotations

import time
from typing import Callable, List, Optional

from core.dependency_manager import DependencyManager
from core.event_bus import EventBus
from core.logger import error as log_error
from core.pipeline import AnalyzerStep
from events.scan_events import AFTER_ANALYZER, ANALYZER_ERROR, BEFORE_ANALYZER, SECRET_FOUND
from models.scan_context import ScanContext

ProgressCallback = Callable[[str], None]


def _has_secret_findings(report: dict) -> bool:
    if report.get("secrets"):
        return True
    return bool(report.get("total_risk_score", 0))


class AnalyzerManager:
    """Runs analyzer steps in dependency order with per-step timing, error isolation,
    and event-bus notifications. One broken analyzer never stops the rest of the scan."""

    def run(
        self,
        context: ScanContext,
        steps: List[AnalyzerStep],
        event_bus: EventBus,
        progress_callback: Optional[ProgressCallback] = None,
    ) -> ScanContext:
        dependency_manager = DependencyManager(steps)

        for step in dependency_manager.ordered_steps():
            if not dependency_manager.is_available(step):
                # A dependency failed (raised) - cascade the skip, since its empty_result
                # may not be a reliable input. A disabled dependency is not cascaded: its
                # empty_result is a well-formed, intentional fallback value.
                context.reports[step.name] = self._empty(step)
                context.timeline.append({"stage": step.name, "status": "skipped", "duration": 0.0})
                dependency_manager.mark_unavailable(step.name)
                continue

            if not step.enabled:
                context.reports[step.name] = self._empty(step)
                context.timeline.append({"stage": step.name, "status": "disabled", "duration": 0.0})
                continue

            if progress_callback is not None:
                progress_callback(step.name)
            event_bus.publish(BEFORE_ANALYZER, {"stage": step.name})

            start = time.perf_counter()
            try:
                context.reports[step.name] = step.run(context)
                status = "ok"
            except Exception as exc:  # noqa: BLE001 - isolate one analyzer's failure from the rest
                log_error(f"Analyzer '{step.name}' failed -> {exc}")
                context.errors[step.name] = str(exc)
                context.reports[step.name] = self._empty(step)
                dependency_manager.mark_unavailable(step.name)
                status = "error"
                event_bus.publish(ANALYZER_ERROR, {"stage": step.name, "error": str(exc)})

            duration = round(time.perf_counter() - start, 3)
            context.metrics[step.name] = duration
            context.timeline.append({"stage": step.name, "status": status, "duration": duration})
            event_bus.publish(AFTER_ANALYZER, {"stage": step.name, "status": status, "duration": duration})

            if step.name in ("secret_discovery", "secret_intelligence") and _has_secret_findings(
                context.reports[step.name]
            ):
                event_bus.publish(SECRET_FOUND, {"stage": step.name, "report": context.reports[step.name]})

        return context

    @staticmethod
    def _empty(step: AnalyzerStep) -> dict:
        return dict(step.empty_result) if isinstance(step.empty_result, dict) else step.empty_result
