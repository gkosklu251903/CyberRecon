import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sdk.finding import Finding, Severity
from sdk.result import PluginResult


def test_default_status_is_completed():
    result = PluginResult()

    assert result.status == "completed"
    assert result.to_dict()["findings"] == []


def test_finding_objects_are_converted_to_dicts():
    finding = Finding(title="X", severity=Severity.HIGH)
    result = PluginResult(findings=[finding])

    payload = result.to_dict()
    assert payload["findings"] == [finding.to_dict()]


def test_plain_dict_findings_pass_through_unchanged():
    raw_finding = {"title": "Y", "severity": "Low"}
    result = PluginResult(findings=[raw_finding])

    assert result.to_dict()["findings"] == [raw_finding]


def test_mixed_finding_and_dict_list_both_convert_correctly():
    finding = Finding(title="X", severity=Severity.INFO)
    raw_finding = {"title": "Y", "severity": "Low"}
    result = PluginResult(findings=[finding, raw_finding])

    payload = result.to_dict()
    assert payload["findings"] == [finding.to_dict(), raw_finding]


def test_data_errors_metadata_round_trip():
    result = PluginResult(data={"a": 1}, errors=["oops"], metadata={"scanned": True})

    payload = result.to_dict()
    assert payload["data"] == {"a": 1}
    assert payload["errors"] == ["oops"]
    assert payload["metadata"] == {"scanned": True}
