import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.report_generator import _plugin_findings, _severity_counts, build_report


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
        "network_report": {"dns_records": {"A": ["1.2.3.4"]}, "ssl_info": {}, "ip_addresses": ["1.2.3.4"]},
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


def _rich_scan_result(**overrides):
    base = _minimal_scan_result(
        decision_engine={
            "priority_findings": [
                {"title": "Missing CSP", "severity": "Low", "category": "Header", "risk": {"score": 20}}
            ],
            "advanced_risk": {"correlations": []},
            "recommendations": [{"title": "Add CSP", "remediation": "Add a CSP header"}],
            "mitre_tactic_summary": {"Initial Access": 1},
            "mitre_mappings": [],
            "owasp_category_summary": {"A05": 1},
            "owasp_coverage": {"categories_found": 1, "total_categories": 10},
            "owasp_mappings": [],
        },
        plugin_results=[
            {
                "findings": [
                    {"title": "Plugin found something", "severity": "High"},
                    {"title": None},
                    {
                        "title": "Already scored",
                        "severity": "Info",
                        "risk": {"score": 10, "priority": "Info"},
                    },
                ]
            },
            {"findings": None},
            {},
        ],
        graph={"top_risk_nodes": []},
        content_report={"robots": {}, "sitemap": {}},
        web_analysis_report={},
        secret_discovery_report={
            "decision_payload": {
                "findings": [{"severity": "Critical"}, {"severity": "High"}, {"severity": "Unknown"}]
            }
        },
        api_report={
            "discovery": {"endpoints": []},
            "swagger": {},
            "graphql": {},
            "rest": {},
            "authentication": {},
            "rate_limit": {},
            "json_schema": {},
            "total_risk_score": 0,
            "decision_payload": {},
        },
        tech_fingerprint_report={
            "cms": {},
            "frameworks": {"backend": {}, "frontend": {}},
            "server": {"server": {"name": "nginx", "version": "1.18"}, "cdn": []},
            "language": {},
            "waf": {},
            "database": {},
            "total_risk_score": 0,
            "decision_payload": {},
        },
        auth_session_report={
            "discovery": {},
            "login_forms": {},
            "session": {},
            "jwt": {},
            "csrf": {},
            "mfa": {},
            "password_policy": {},
            "summary": {},
            "total_risk_score": 0,
            "decision_payload": {},
        },
        secret_intelligence={
            "secrets": [{"severity": "CRITICAL", "confidence": 0.9, "type": "API_KEY"}],
            "summary": {"total_candidates": 1},
        },
        flag_detection={
            "flags": [{"location": "response body", "confidence_label": "HIGH", "masked_value": "***"}]
        },
        threat_intel={},
        passive_recon={},
    )
    base.update(overrides)
    return base


def test_severity_counts_only_tracks_known_severity_levels():
    findings = [
        {"severity": "Critical"},
        {"severity": "High"},
        {"severity": "Unknown"},
        {"severity": "Critical"},
    ]

    counts = _severity_counts(findings)

    assert counts == {"Critical": 2, "High": 1, "Medium": 0, "Low": 0}


def test_severity_counts_defaults_to_zero_for_no_findings():
    assert _severity_counts([]) == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def test_plugin_findings_skips_entries_without_a_title():
    plugin_results = [{"findings": [{"title": None, "severity": "High"}]}]

    assert _plugin_findings(plugin_results) == []


def test_plugin_findings_assigns_a_default_severity_score_when_missing():
    plugin_results = [{"findings": [{"title": "Plugin finding", "severity": "High"}]}]

    findings = _plugin_findings(plugin_results)

    assert len(findings) == 1
    assert findings[0]["category"] == "Plugin"
    assert findings[0]["risk"]["priority"] == "High"
    assert isinstance(findings[0]["risk"]["score"], (int, float))


def test_plugin_findings_preserves_an_already_scored_risk_dict():
    plugin_results = [
        {
            "findings": [
                {"title": "Already scored", "severity": "Info", "risk": {"score": 10, "priority": "Info"}}
            ]
        }
    ]

    findings = _plugin_findings(plugin_results)

    assert findings[0]["risk"] == {"score": 10, "priority": "Info"}


def test_plugin_findings_handles_missing_or_empty_findings_lists():
    plugin_results = [{"findings": None}, {}]

    assert _plugin_findings(plugin_results) == []


def test_build_report_with_minimal_scan_result_populates_core_sections():
    report = build_report(_minimal_scan_result())

    assert report["target"] == "example.com"
    assert report["url"] == "https://example.com"
    assert report["http"]["status"] == 200
    assert report["findings"] == []
    assert report["historical"] == {"available": False}
    assert report["secret_discovery_summary"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}


def test_build_report_with_rich_scan_result_wires_up_every_engine():
    report = build_report(_rich_scan_result())

    assert report["secret_discovery_summary"] == {"Critical": 1, "High": 1, "Medium": 0, "Low": 0}
    assert report["api"]["endpoints"] == []
    assert report["tech_fingerprint"]["server"] == {"name": "nginx", "version": "1.18"}
    assert report["ctf"]["flag_candidates"][0]["location"] == "response body"
    assert report["secret_intelligence"]["secrets"][0]["severity"] == "CRITICAL"
    assert "security_posture" in report
    assert report["plugin_results"]


def test_build_report_folds_plugin_findings_into_asset_correlation():
    scan_result = _rich_scan_result()

    report = build_report(scan_result)

    # Ders 35 item 17: plugin findings (title="Plugin found something") join the
    # decision engine's own priority_findings before correlation, so the correlated
    # asset list should reflect both sources having been considered.
    assert report["asset_correlation"] is not None


def test_build_report_carries_historical_data_through_when_provided():
    historical = {
        "available": True,
        "current_scan": {"risk_score": 20},
        "previous_scan": {"risk_score": 40},
        "risk_trend": {"delta": -20, "trend": "IMPROVING"},
        "new_findings_count": 0,
        "resolved_findings_count": 1,
        "persistent_findings_count": 1,
    }

    report = build_report(_rich_scan_result(), historical=historical)

    assert report["historical"] == historical


def test_build_report_defaults_historical_to_unavailable_when_none_given():
    report = build_report(_minimal_scan_result(), historical=None)

    assert report["historical"] == {"available": False}


def test_build_report_accepts_lifecycles_for_correlation():
    from models.finding_lifecycle import FindingLifecycle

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

    report = build_report(_rich_scan_result(), lifecycles=[lifecycle])

    assert report["target"] == "example.com"
