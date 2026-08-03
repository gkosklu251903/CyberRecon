"""Ders 45 item 10 - the Plugin Executor's timeout leg.

    Plugin -> Timeout -> Exception Handling -> Result

Exception handling and Result-building already lived in plugins/manager.PluginManager.
run_plugins() (Ders 35/36) - this module adds the missing Timeout step: a plugin's
run() executes on a worker thread, and a hung/slow plugin is abandoned (never killed -
Python can't force-stop a thread - just no longer waited on) once its budget is up, so
it can never block the rest of a scan or workflow (Ders 45's explicit safety goal:
"Hatalı bir plugin, tüm CyberRecon'u durdurmamalıdır").
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeoutError
from typing import Any, Callable, Optional

DEFAULT_TIMEOUT_SECONDS = 30


class PluginTimeoutError(RuntimeError):
    """Raised when a plugin's run() exceeds its configured timeout."""


def run_with_timeout(fn: Callable[[], Any], timeout_seconds: Optional[float]) -> Any:
    """Runs `fn()` and returns its result, raising PluginTimeoutError if it takes longer
    than `timeout_seconds`. `timeout_seconds` of `None`/`0` disables the timeout entirely
    (config/plugins.yaml's `timeout_enabled: false`, or a plugin explicitly opted out)."""
    if not timeout_seconds:
        return fn()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(fn)
        try:
            return future.result(timeout=timeout_seconds)
        except FutureTimeoutError as error:
            raise PluginTimeoutError(f"exceeded its {timeout_seconds}s timeout") from error
