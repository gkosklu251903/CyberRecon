import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from plugins.base import Plugin
from plugins.executor import DEFAULT_TIMEOUT_SECONDS, PluginTimeoutError, run_with_timeout
from plugins.manager import PluginManager


class _FakeContext:
    def __init__(self, target="example.com"):
        self.target = target


class _SlowPlugin(Plugin):
    name = "slow_plugin"

    def run(self, context):
        time.sleep(0.3)
        return {"data": {}}


class _FastPlugin(Plugin):
    name = "fast_plugin"

    def run(self, context):
        return {"data": {"ok": True}}


def test_run_with_timeout_returns_the_function_result_when_within_budget():
    assert run_with_timeout(lambda: 42, timeout_seconds=5) == 42


def test_run_with_timeout_raises_when_the_function_is_too_slow():
    def _slow():
        time.sleep(0.3)
        return "never gets here"

    try:
        run_with_timeout(_slow, timeout_seconds=0.05)
    except PluginTimeoutError as error:
        assert "0.05" in str(error)
    else:
        raise AssertionError("expected PluginTimeoutError")


def test_run_with_timeout_disabled_when_timeout_is_none_or_zero():
    assert run_with_timeout(lambda: "fast", timeout_seconds=None) == "fast"
    assert run_with_timeout(lambda: "fast", timeout_seconds=0) == "fast"


def test_plugin_manager_marks_a_slow_plugin_as_error_without_hanging():
    """Ders 45 item 10 - Plugin -> Timeout -> Exception Handling -> Result, and the rest
    of the run must not be blocked by one hung plugin."""
    manager = PluginManager()
    manager.config = {"timeout": 0.05}
    manager.plugins = [_SlowPlugin(), _FastPlugin()]

    start = time.monotonic()
    results = manager.run_plugins(_FakeContext())
    elapsed = time.monotonic() - start

    by_name = {result["name"]: result for result in results}
    assert by_name["slow_plugin"]["status"] == "error"
    assert "timeout" in by_name["slow_plugin"]["error"].lower()
    assert by_name["fast_plugin"]["status"] == "ok"
    # The fast plugin still ran (and completed) well inside a couple of seconds - the
    # slow plugin's abandoned thread never blocked it.
    assert elapsed < 2.0


def test_per_plugin_timeout_override_takes_precedence_over_the_global_default():
    manager = PluginManager()
    manager.config = {"timeout": DEFAULT_TIMEOUT_SECONDS, "slow_plugin": {"enabled": True, "timeout": 0.05}}
    manager.plugins = [_SlowPlugin()]

    results = manager.run_plugins(_FakeContext())
    assert results[0]["status"] == "error"


def test_timeout_enforcement_can_be_turned_off_globally():
    manager = PluginManager()
    manager.config = {"timeout_enabled": False, "timeout": 0.01}
    manager.plugins = [_FastPlugin()]

    assert manager._timeout_for(manager.plugins[0]) is None
