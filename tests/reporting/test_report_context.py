import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from models.finding_lifecycle import FindingLifecycle
from reporting.report_context import ReportContext


def _minimal_scan_result(**overrides):
    base = {
        "target": "example.com",
        "url": "https://example.com",
        "status": 200,
        "server": "nginx",
        "content_type": "text/html",
        "title": "Example",
        "language": "en",
        "page_size": 1024,
        "time": 0.5,
        "network_report": {"dns_records": {}, "ssl_info": {}, "ip_addresses": []},
        "port_report": {"ports": []},
        "technology_report": {"technologies": []},
        "decision_report": {
            "findings": [],
            "risk_summary": {"total_score": 0, "risk_level": "Low"},
            "recommendations": [],
            "owasp_top10": [],
            "mitre_techniques": [],
            "asset_summary": {},
        },
    }
    base.update(overrides)
    return base


def test_build_delegates_to_report_generator_with_defaults():
    context = ReportContext(scan_result=_minimal_scan_result())

    report = context.build()

    assert report["target"] == "example.com"
    assert report["historical"] == {"available": False}


def test_build_passes_through_historical_and_lifecycles():
    historical = {
        "available": True,
        "current_scan": {"risk_score": 10},
        "previous_scan": {"risk_score": 30},
        "risk_trend": {"delta": -20, "trend": "IMPROVING"},
        "new_findings_count": 0,
        "resolved_findings_count": 1,
        "persistent_findings_count": 0,
    }
    lifecycle = FindingLifecycle(
        fingerprint="fp-1",
        target="example.com",
        title="Missing CSP",
        category="Header",
        severity="Low",
        first_seen="2024-01-01T00:00:00Z",
        last_seen="2024-01-02T00:00:00Z",
        status="persistent",
    )
    context = ReportContext(scan_result=_minimal_scan_result(), historical=historical, lifecycles=[lifecycle])

    report = context.build()

    assert report["historical"] == historical


def test_lifecycles_default_to_an_empty_list():
    context = ReportContext(scan_result=_minimal_scan_result())

    assert context.lifecycles == []


def test_historical_defaults_to_none():
    context = ReportContext(scan_result=_minimal_scan_result())

    assert context.historical is None
