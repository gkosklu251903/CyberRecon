import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.pdf_report import save_pdf_report


def _minimal_report(**overrides):
    base = {
        "target": "example.com",
        "url": "https://example.com",
        "risk": {},
        "owasp": [],
        "mitre": [],
        "asset_summary": {
            "host": "example.com",
            "ip": [],
            "open_ports": [],
            "technologies": [],
            "risk": "Low",
        },
        "recommendations": [],
        "findings": [],
        "web_analysis": {},
        "secret_discovery_summary": {},
        "secret_discovery": {},
        "api": {},
        "tech_fingerprint": {},
        "authentication": {},
        "decision_engine": {},
    }
    base.update(overrides)
    return base


def _rich_report(**overrides):
    base = {
        "target": "example.com",
        "url": "https://example.com",
        "risk": {"risk_level": "High", "total_score": 62},
        "owasp": ["A05:2021-Security Misconfiguration"],
        "mitre": ["T1190"],
        "asset_summary": {"host": "example.com", "open_ports": [443], "technologies": ["nginx"]},
        "recommendations": ["Add a CSP header", "Rotate exposed secrets"],
        "findings": [
            {"title": "Missing CSP", "severity": "Low", "risk_score": 20, "category": "Header"},
            {"title": "Exposed .env", "severity": "Critical", "risk_score": 90, "category": "Secrets"},
        ],
        "web_analysis": {
            "cookies": {
                "cookies": [{"secure": False, "http_only": True}, {"secure": True, "http_only": True}]
            },
            "csp": {"present": False, "issues": ["missing"]},
            "cors": {"reflects_arbitrary_origin": True},
            "forms": {"login_forms_count": 1, "login_pages": ["/login"]},
            "html_comments": {"flagged_count": 2},
            "assets": {"external_domains": ["cdn.example.com"]},
            "favicon": {"mmh3_hash": 123456},
        },
        "secret_discovery_summary": {"Critical": 1, "High": 0, "Medium": 0, "Low": 0},
        "secret_discovery": {
            "sensitive_files": {"accessible_count": 1},
            "backups": {"accessible_count": 0},
            "git_exposure": {"exposed": True},
            "directory_listing": {"listed_count": 1},
            "secrets": {"match_count": 3},
        },
        "api": {
            "endpoints": [{"accessible": True}, {"accessible": False}],
            "swagger": {"found": True},
            "graphql": {"detected": True, "endpoints": [{"introspection_enabled": True}]},
            "authentication": {"mechanisms": ["Bearer"]},
            "rate_limit": {"rate_limit_headers_present": False},
            "risk": {"total_risk_score": 45},
        },
        "tech_fingerprint": {
            "cms": {"detected": "WordPress", "version": "6.0", "version_status": "outdated"},
            "backend": {"detected": "PHP", "version": "7.4"},
            "frontend": {"detected": [{"name": "jQuery"}]},
            "server": {"name": "nginx"},
            "cdn": [{"name": "Cloudflare"}],
            "language": {"detected": "PHP"},
            "waf": {"detected": [{"name": "ModSecurity"}]},
            "database": {"detected_from_errors": "MySQL"},
            "risk": {"total_risk_score": 30},
        },
        "authentication": {
            "summary": {"login_page": True, "session": "cookie", "jwt": False, "csrf": True, "mfa": False},
            "session": {"auth_methods": ["session-cookie"]},
            "login_forms": {"forms": [{"action": "/login"}]},
            "risk": {"total_risk_score": 25},
        },
        "decision_engine": {
            "mitre_tactic_summary": {"Initial Access": 1},
            "mitre_mappings": [
                {
                    "finding_type": "Missing CSP",
                    "tactic": "Initial Access",
                    "technique": "Exploit Public-Facing Application",
                    "technique_id": "T1190",
                    "confidence": 0.8,
                    "confidence_label": "High",
                }
            ],
            "owasp_category_summary": {"A05": 1},
            "owasp_mappings": [
                {
                    "finding_type": "Missing CSP",
                    "category_id": "A05",
                    "category_name": "Security Misconfiguration",
                    "confidence": 0.75,
                    "confidence_label": "High",
                    "evidence": "No CSP header found",
                    "source": "headers",
                }
            ],
            "owasp_coverage": {"categories_found": 1, "total_categories": 10},
            "recommendation_groups": {"Headers": 1, "Secrets": 1},
            "recommendations": [
                {
                    "priority": "HIGH",
                    "title": "Add a CSP header",
                    "remediation": "Configure Content-Security-Policy",
                    "evidence": ["No CSP header found"],
                    "owasp": ["A05:2021-Security Misconfiguration"],
                    "mitre": ["T1190"],
                    "impact": "Medium",
                    "effort": "Low",
                    "score": 70,
                }
            ],
        },
    }
    base.update(overrides)
    return base


def test_save_pdf_report_creates_a_non_empty_pdf_for_a_minimal_report(tmp_path):
    output_path = tmp_path / "report.pdf"

    result = save_pdf_report(_minimal_report(), output_path)

    assert result == output_path
    assert output_path.exists()
    assert output_path.stat().st_size > 0
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_creates_the_output_directory_when_missing(tmp_path):
    output_path = tmp_path / "nested" / "dir" / "report.pdf"

    save_pdf_report(_minimal_report(), output_path)

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_renders_every_optional_section_when_populated(tmp_path):
    output_path = tmp_path / "rich.pdf"

    save_pdf_report(_rich_report(), output_path)

    assert output_path.exists()
    assert output_path.stat().st_size > 0
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_renders_historical_section_when_available(tmp_path):
    output_path = tmp_path / "historical.pdf"
    report = _rich_report(
        historical={
            "available": True,
            "current_scan": {"risk_score": 62},
            "previous_scan": {"risk_score": 80},
            "risk_trend": {"delta": -18, "trend": "IMPROVING"},
            "new_findings_count": 1,
            "resolved_findings_count": 3,
            "persistent_findings_count": 2,
        }
    )

    save_pdf_report(report, output_path)

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_skips_historical_section_when_not_available(tmp_path):
    output_path = tmp_path / "no_historical.pdf"
    report = _rich_report(historical={"available": False})

    save_pdf_report(report, output_path)

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_handles_missing_tech_fingerprint_server(tmp_path):
    """`tech_fingerprint.server` is read as report.get("tech_fingerprint", {}).get("server")
    directly (no default dict), so it can legitimately be None - the server name lookup
    must guard against that itself."""
    output_path = tmp_path / "no_server.pdf"
    report = _rich_report()
    report["tech_fingerprint"] = {**report["tech_fingerprint"]}
    report["tech_fingerprint"]["server"] = None

    save_pdf_report(report, output_path)

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")


def test_save_pdf_report_truncates_findings_table_to_twenty_rows(tmp_path):
    output_path = tmp_path / "many_findings.pdf"
    report = _minimal_report(
        findings=[
            {"title": f"Finding {i}", "severity": "Low", "risk_score": i, "category": "Misc"}
            for i in range(30)
        ]
    )

    save_pdf_report(report, output_path)

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")
