import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from plugins.context import PluginContext


def test_defaults_are_empty_not_shared_mutable_state():
    context_a = PluginContext(target="a.com")
    context_b = PluginContext(target="b.com")

    context_a.shared_results["network"] = {"ip_addresses": ["1.2.3.4"]}

    assert context_b.shared_results == {}
    assert context_a.config == {}
    assert context_a.metadata == {}
    assert context_a.scan_id is None
    assert context_a.logger is None


def test_full_construction_ders35_item10_fields():
    context = PluginContext(
        target="example.com",
        config={"technology": {"enabled": True}},
        scan_id="S1",
        metadata={"module": "scanners.scanner"},
        shared_results={"network": {"domain": "example.com"}},
        logger=object(),
        http="fake-response",
        headers={"Server": "nginx"},
        ports=[80, 443],
        findings=[{"title": "X"}],
    )

    assert context.target == "example.com"
    assert context.scan_id == "S1"
    assert context.shared_results["network"]["domain"] == "example.com"
    assert context.headers["Server"] == "nginx"
    assert context.ports == [80, 443]
    assert context.findings == [{"title": "X"}]
