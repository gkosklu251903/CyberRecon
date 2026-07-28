from __future__ import annotations

from collections import defaultdict
from typing import Any, Callable, Dict, List

from core.logger import error
from events.scan_events import Event

Handler = Callable[[Event], None]


class EventBus:
    """Minimal synchronous pub/sub used to notify plugins/subscribers of scan lifecycle events."""

    def __init__(self) -> None:
        self._handlers: Dict[str, List[Handler]] = defaultdict(list)

    def subscribe(self, event_name: str, handler: Handler) -> None:
        self._handlers[event_name].append(handler)

    def publish(self, event_name: str, payload: Dict[str, Any] | None = None) -> None:
        event = Event(name=event_name, payload=payload or {})
        for handler in self._handlers.get(event_name, []):
            try:
                handler(event)
            except Exception as exc:  # noqa: BLE001 - one bad subscriber must not break the scan
                error(f"EventBus handler error on '{event_name}' -> {exc}")
