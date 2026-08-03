import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from models.finding import Finding
from risk.risk_engine import RiskEngine


def _finding(**overrides):
    defaults = dict(
        title="Missing CSP",
        description="No Content-Security-Policy header set.",
        severity="Low",
        risk_score=10,
        owasp_top10=["A05:2021-Security Misconfiguration"],
        mitre_techniques=["T1190"],
        recommendation="Add a CSP header.",
        confidence=80,
        category="Header",
    )
    defaults.update(overrides)
    return Finding(**defaults)


def test_score_findings_sums_risk_scores_and_dedupes_owasp_mitre():
    findings = [
        _finding(
            risk_score=10, owasp_top10=["A05:2021-Security Misconfiguration"], mitre_techniques=["T1190"]
        ),
        _finding(
            risk_score=15,
            owasp_top10=["A05:2021-Security Misconfiguration", "A01:2021-Broken Access Control"],
            mitre_techniques=["T1190", "T1565"],
        ),
    ]

    engine = RiskEngine()
    result = engine.score_findings(findings)

    assert result["total_score"] == 25
    assert result["risk_level"] == "Medium"
    assert result["owasp_top10"] == ["A01:2021-Broken Access Control", "A05:2021-Security Misconfiguration"]
    assert result["mitre_techniques"] == ["T1190", "T1565"]


def test_score_findings_with_no_findings_is_low_risk():
    result = RiskEngine().score_findings([])

    assert result["total_score"] == 0
    assert result["risk_level"] == "Low"
    assert result["owasp_top10"] == []
    assert result["mitre_techniques"] == []


def test_get_risk_level_boundaries():
    engine = RiskEngine()

    assert engine.get_risk_level(0) == "Low"
    assert engine.get_risk_level(20) == "Low"
    assert engine.get_risk_level(21) == "Medium"
    assert engine.get_risk_level(50) == "Medium"
    assert engine.get_risk_level(51) == "High"
    assert engine.get_risk_level(80) == "High"
    assert engine.get_risk_level(81) == "Critical"
    assert engine.get_risk_level(150) == "Critical"


def test_build_intelligence_categorizes_by_severity_and_summarizes_counts():
    findings = [
        _finding(severity="Critical"),
        _finding(severity="Critical"),
        _finding(severity="High"),
        _finding(severity="Info"),
    ]

    result = RiskEngine().build_intelligence(findings)

    assert len(result["findings_by_severity"]["Critical"]) == 2
    assert len(result["findings_by_severity"]["High"]) == 1
    assert result["summary"] == {"critical": 2, "high": 1, "medium": 0, "low": 0, "info": 1}


def test_build_intelligence_creates_a_new_bucket_for_an_unrecognized_severity():
    """`categorized.setdefault(finding.severity, [])` means an unexpected severity
    string (e.g. from a plugin) lands in its own ad-hoc bucket rather than being
    dropped or raising - it just won't show up in `summary`, which only ever reads
    the five known keys."""
    findings = [_finding(severity="Unknown")]

    result = RiskEngine().build_intelligence(findings)

    assert result["findings_by_severity"]["Unknown"][0]["severity"] == "Unknown"
    assert result["summary"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


def test_build_asset_summary_lists_only_open_ports_and_known_fields():
    data = {
        "network_report": {"ip_addresses": ["1.2.3.4"]},
        "decision_report": {"risk_level": "Medium"},
        "ports": [{"port": 22, "status": "OPEN"}, {"port": 8080, "status": "CLOSED"}],
        "technologies": [{"name": "nginx"}],
    }

    summary = RiskEngine().build_asset_summary("example.com", data)

    assert summary == {
        "host": "example.com",
        "ip": ["1.2.3.4"],
        "open_ports": [22],
        "technologies": ["nginx"],
        "risk": "Medium",
    }


def test_build_asset_summary_defaults_when_top_level_ports_and_technologies_are_absent():
    """NOTE: build_asset_summary reads top-level data["ports"]/data["technologies"],
    not data["port_report"]["ports"]/data["technology_report"]["technologies"] like
    build_overall_report does elsewhere in this same class - when only the nested
    *_report shape is present (the normal scan_result shape), open_ports/technologies
    silently come back empty instead of reflecting the actual scan."""
    data = {
        "network_report": {},
        "decision_report": {},
        "port_report": {"ports": [{"port": 22, "status": "OPEN"}]},
        "technology_report": {"technologies": [{"name": "nginx"}]},
    }

    summary = RiskEngine().build_asset_summary("example.com", data)

    assert summary["open_ports"] == []
    assert summary["technologies"] == []
    assert summary["ip"] == []
    assert summary["risk"] == "Unknown"


def test_build_overall_report_assembles_every_section():
    findings = [_finding(severity="High", risk_score=30)]
    data = {
        "target": "example.com",
        "url": "https://example.com",
        "status": 200,
        "server": "nginx",
        "content_type": "text/html",
        "page_size": 2048,
        "network_report": {"dns_records": {"A": ["1.2.3.4"]}, "ssl_info": {}, "ip_addresses": ["1.2.3.4"]},
        "port_report": {"ports": [{"port": 443, "status": "OPEN"}]},
        "technology_report": {"technologies": [{"name": "nginx"}]},
        "decision_report": {"recommendations": ["Patch nginx"], "risk_level": "High"},
    }

    report = RiskEngine().build_overall_report(data, findings)

    assert report["target"] == "example.com"
    assert report["http"]["status"] == 200
    assert report["risk"]["total_score"] == 30
    assert report["owasp"] == report["risk"]["owasp_top10"]
    assert report["mitre"] == report["risk"]["mitre_techniques"]
    assert report["findings"][0]["title"] == "Missing CSP"
    assert report["recommendations"] == ["Patch nginx"]
    assert report["intelligence"]["summary"]["high"] == 1
    assert report["asset_summary"]["host"] == "example.com"


def test_to_json_model_returns_the_report_unchanged():
    report = {"target": "example.com", "findings": []}

    assert RiskEngine().to_json_model(report) is report
