import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from sdk.exceptions import PluginValidationError
from sdk.finding import Finding, Severity


def test_severity_enum_values_match_existing_title_case_convention():
    assert Severity.HIGH.value == "High"
    assert Severity.CRITICAL.value == "Critical"


def test_finding_accepts_severity_as_enum():
    finding = Finding(title="X", severity=Severity.HIGH)

    assert finding.severity is Severity.HIGH


def test_finding_normalizes_a_free_form_string_severity():
    finding = Finding(title="X", severity="high")

    assert finding.severity is Severity.HIGH


def test_finding_rejects_unknown_severity():
    with pytest.raises(PluginValidationError):
        Finding(title="X", severity="super dangerous")


def test_finding_rejects_empty_title():
    with pytest.raises(PluginValidationError):
        Finding(title="", severity=Severity.INFO)


def test_finding_rejects_confidence_out_of_range():
    with pytest.raises(PluginValidationError):
        Finding(title="X", severity=Severity.INFO, confidence=1.5)


def test_to_dict_scales_confidence_to_0_100():
    finding = Finding(title="X", severity=Severity.MEDIUM, confidence=0.92)

    assert finding.to_dict()["confidence"] == 92


def test_to_dict_carries_mitre_and_owasp_mappings():
    finding = Finding(
        title="X", severity=Severity.HIGH, mitre=["T1595"], owasp=["A05:2021-Security Misconfiguration"]
    )

    payload = finding.to_dict()
    assert payload["mitre_techniques"] == ["T1595"]
    assert payload["owasp_top10"] == ["A05:2021-Security Misconfiguration"]


def test_each_finding_gets_a_distinct_id():
    first = Finding(title="X", severity=Severity.INFO)
    second = Finding(title="X", severity=Severity.INFO)

    assert first.id != second.id
