import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

import plugins.context
import sdk.context


def test_sdk_context_reexports_the_engine_context_without_duplicating_it():
    """Ders 36 item 4 - the SDK doesn't define its own competing PluginContext type; it
    re-exports plugins.context.PluginContext so a plugin author's `isinstance` checks
    and PluginManager's own construction agree on exactly one class."""
    assert sdk.context.PluginContext is plugins.context.PluginContext


def test_context_exposes_the_ders36_item4_fields():
    context = sdk.context.PluginContext(target="example.com", scan_id="S1", metadata={"k": "v"})

    assert context.target == "example.com"
    assert context.scan_id == "S1"
    assert context.config == {}
    assert context.metadata == {"k": "v"}
