from pathlib import Path
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def _text_or_dash(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) if value else "-"
    return str(value)


def _build_table_data(mapping: Dict[str, Any]) -> List[List[str]]:
    return [[str(key), _text_or_dash(value)] for key, value in mapping.items()]


def save_pdf_report(report: Dict[str, Any], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(str(output_path), pagesize=letter)
    styles = getSampleStyleSheet()
    heading = Paragraph("CyberRecon Executive Report", styles["Title"])
    story = [heading, Spacer(1, 12)]

    summary_table = Table(
        [
            ["Target", report.get("target", "-")],
            ["URL", report.get("url", "-")],
            ["Risk Level", report.get("risk", {}).get("risk_level", "-")],
            ["Total Risk Score", _text_or_dash(report.get("risk", {}).get("total_score"))],
            ["OWASP", _text_or_dash(report.get("owasp", []))],
            ["MITRE", _text_or_dash(report.get("mitre", []))],
        ],
        colWidths=[120, 380],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.black),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )

    story.append(Paragraph("Executive Summary", styles["Heading2"]))
    story.append(summary_table)
    story.append(Spacer(1, 12))

    historical = report.get("historical") or {}
    if historical.get("available"):
        risk_trend = historical.get("risk_trend", {})
        historical_table = Table(
            [
                ["Current Risk", _text_or_dash(historical.get("current_scan", {}).get("risk_score"))],
                ["Previous Risk", _text_or_dash(historical.get("previous_scan", {}).get("risk_score"))],
                ["Risk Delta", _text_or_dash(risk_trend.get("delta"))],
                ["Trend", _text_or_dash(risk_trend.get("trend"))],
                ["New Findings", _text_or_dash(historical.get("new_findings_count"))],
                ["Resolved Findings", _text_or_dash(historical.get("resolved_findings_count"))],
                ["Persistent Findings", _text_or_dash(historical.get("persistent_findings_count"))],
            ],
            colWidths=[120, 380],
        )
        historical_table.setStyle(
            TableStyle(
                [
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                ]
            )
        )
        story.append(Paragraph("Historical Security Analysis", styles["Heading2"]))
        story.append(historical_table)
        story.append(Spacer(1, 12))

    asset = report.get("asset_summary", {})
    asset_table = Table(_build_table_data(asset), colWidths=[120, 380])
    asset_table.setStyle(
        TableStyle(
            [
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("Asset Summary", styles["Heading2"]))
    story.append(asset_table)
    story.append(Spacer(1, 12))

    recommendations = report.get("recommendations", [])
    story.append(Paragraph("Recommendations", styles["Heading2"]))
    if recommendations:
        for item in recommendations:
            story.append(Paragraph(f"• {item}", styles["Normal"]))
    else:
        story.append(Paragraph("No recommendations available.", styles["Normal"]))
    story.append(Spacer(1, 12))

    findings = report.get("findings", [])
    story.append(Paragraph("Findings", styles["Heading2"]))
    if findings:
        table_data = [["Title", "Severity", "Risk Score", "Category"]]
        for finding in findings[:20]:
            table_data.append(
                [
                    finding.get("title", "-"),
                    finding.get("severity", "-"),
                    _text_or_dash(finding.get("risk_score")),
                    finding.get("category", "-"),
                ]
            )
        findings_table = Table(table_data, colWidths=[180, 80, 80, 160])
        findings_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                ]
            )
        )
        story.append(findings_table)
    else:
        story.append(Paragraph("No findings recorded.", styles["Normal"]))
    story.append(Spacer(1, 12))

    web_analysis = report.get("web_analysis", {})
    web_summary = {
        "Cookies flagged": sum(
            1
            for cookie in web_analysis.get("cookies", {}).get("cookies", [])
            if not cookie.get("secure") or not cookie.get("http_only")
        ),
        "CSP present": web_analysis.get("csp", {}).get("present", False),
        "CSP issues": len(web_analysis.get("csp", {}).get("issues", [])),
        "CORS reflects arbitrary origin": web_analysis.get("cors", {}).get(
            "reflects_arbitrary_origin", False
        ),
        "Login forms found": web_analysis.get("forms", {}).get("login_forms_count", 0),
        "Login endpoints found": len(web_analysis.get("forms", {}).get("login_pages", [])),
        "Flagged HTML comments": web_analysis.get("html_comments", {}).get("flagged_count", 0),
        "External domains": len(web_analysis.get("assets", {}).get("external_domains", [])),
        "Favicon mmh3 hash": web_analysis.get("favicon", {}).get("mmh3_hash"),
    }
    web_table = Table(_build_table_data(web_summary), colWidths=[220, 280])
    web_table.setStyle(
        TableStyle(
            [
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("Web Analysis Summary", styles["Heading2"]))
    story.append(web_table)
    story.append(Spacer(1, 12))

    secret_summary = report.get("secret_discovery_summary", {})
    secret_discovery = report.get("secret_discovery", {})
    secret_table_data = [["Severity", "Count"]] + [
        [level, str(secret_summary.get(level, 0))] for level in ("Critical", "High", "Medium", "Low")
    ]
    secret_table = Table(secret_table_data, colWidths=[220, 280])
    secret_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("Secret Discovery", styles["Heading2"]))
    story.append(secret_table)
    story.append(Spacer(1, 6))

    secret_detail = {
        "Sensitive files accessible": secret_discovery.get("sensitive_files", {}).get("accessible_count", 0),
        "Backup files accessible": secret_discovery.get("backups", {}).get("accessible_count", 0),
        "Git exposure": secret_discovery.get("git_exposure", {}).get("exposed", False),
        "Directory listings": secret_discovery.get("directory_listing", {}).get("listed_count", 0),
        "Possible secrets/env vars found": secret_discovery.get("secrets", {}).get("match_count", 0),
    }
    secret_detail_table = Table(_build_table_data(secret_detail), colWidths=[220, 280])
    secret_detail_table.setStyle(
        TableStyle(
            [
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(secret_detail_table)
    story.append(Spacer(1, 12))

    api = report.get("api", {})
    api_endpoints = [item for item in api.get("endpoints", []) if item.get("accessible")]
    api_detail = {
        "Accessible endpoints": len(api_endpoints),
        "Swagger/OpenAPI exposed": api.get("swagger", {}).get("found", False),
        "GraphQL detected": api.get("graphql", {}).get("detected", False),
        "GraphQL introspection enabled": any(
            e.get("introspection_enabled") for e in api.get("graphql", {}).get("endpoints", [])
        ),
        "Authentication mechanisms": _text_or_dash(api.get("authentication", {}).get("mechanisms", [])),
        "Rate limit headers present": api.get("rate_limit", {}).get("rate_limit_headers_present", False),
        "API risk score": _text_or_dash(api.get("risk", {}).get("total_risk_score")),
    }
    api_table = Table(_build_table_data(api_detail), colWidths=[220, 280])
    api_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("API Discovery", styles["Heading2"]))
    story.append(api_table)
    story.append(Spacer(1, 12))

    tech_fingerprint = report.get("tech_fingerprint", {})
    cms = tech_fingerprint.get("cms", {})
    backend = tech_fingerprint.get("backend", {})
    server = tech_fingerprint.get("server")
    tech_detail = {
        "CMS": _text_or_dash(cms.get("detected")),
        "CMS version": _text_or_dash(cms.get("version")),
        "CMS version status": _text_or_dash(cms.get("version_status")),
        "Backend framework": _text_or_dash(backend.get("detected")),
        "Backend framework version": _text_or_dash(backend.get("version")),
        "Frontend": _text_or_dash(
            [item.get("name") for item in tech_fingerprint.get("frontend", {}).get("detected", [])]
        ),
        "Web server": _text_or_dash(server.get("name") if server else None),
        "CDN / Reverse proxy": _text_or_dash([item.get("name") for item in tech_fingerprint.get("cdn", [])]),
        "Programming language": _text_or_dash(tech_fingerprint.get("language", {}).get("detected")),
        "WAF": _text_or_dash(
            [item.get("name") for item in tech_fingerprint.get("waf", {}).get("detected", [])]
        ),
        "Database hints": _text_or_dash(tech_fingerprint.get("database", {}).get("detected_from_errors")),
        "Fingerprint risk score": _text_or_dash(tech_fingerprint.get("risk", {}).get("total_risk_score")),
    }
    tech_table = Table(_build_table_data(tech_detail), colWidths=[220, 280])
    tech_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("CMS & Framework Fingerprint", styles["Heading2"]))
    story.append(tech_table)
    story.append(Spacer(1, 12))

    auth = report.get("authentication", {})
    auth_summary = auth.get("summary", {})
    auth_detail = {
        "Login page": _text_or_dash(auth_summary.get("login_page")),
        "Session": _text_or_dash(auth_summary.get("session")),
        "JWT": _text_or_dash(auth_summary.get("jwt")),
        "CSRF": _text_or_dash(auth_summary.get("csrf")),
        "MFA": _text_or_dash(auth_summary.get("mfa")),
        "Authentication methods": _text_or_dash(auth.get("session", {}).get("auth_methods", [])),
        "Login forms found": len(auth.get("login_forms", {}).get("forms", [])),
        "Auth/session risk score": _text_or_dash(auth.get("risk", {}).get("total_risk_score")),
    }
    auth_table = Table(_build_table_data(auth_detail), colWidths=[220, 280])
    auth_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
            ]
        )
    )
    story.append(Paragraph("Authentication & Session Security", styles["Heading2"]))
    story.append(auth_table)
    story.append(Spacer(1, 12))

    decision_engine = report.get("decision_engine", {})
    mitre_summary = decision_engine.get("mitre_tactic_summary", {})
    mitre_mappings = decision_engine.get("mitre_mappings", [])

    story.append(Paragraph("MITRE ATT&CK Mapping", styles["Heading2"]))
    if mitre_summary:
        summary_rows = [["Tactic", "Findings"]] + [
            [tactic, str(count)] for tactic, count in mitre_summary.items()
        ]
        tactic_table = Table(summary_rows, colWidths=[300, 200])
        tactic_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                ]
            )
        )
        story.append(tactic_table)
    else:
        story.append(Paragraph("No MITRE ATT&CK mappings.", styles["Normal"]))
    story.append(Spacer(1, 12))

    if mitre_mappings:
        mapping_rows = [["Finding", "Tactic", "Technique", "ID", "Confidence"]] + [
            [
                mapping.get("finding_type", "-"),
                mapping.get("tactic", "-"),
                mapping.get("technique", "-"),
                mapping.get("technique_id", "-"),
                f"{round(mapping.get('confidence', 0) * 100)}% ({mapping.get('confidence_label', '-')})",
            ]
            for mapping in mitre_mappings
        ]
        mapping_table = Table(mapping_rows, colWidths=[110, 90, 140, 60, 100])
        mapping_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                ]
            )
        )
        story.append(mapping_table)
        story.append(Spacer(1, 12))

    owasp_summary = decision_engine.get("owasp_category_summary", {})
    owasp_mappings = decision_engine.get("owasp_mappings", [])
    owasp_coverage = decision_engine.get("owasp_coverage", {})

    story.append(Paragraph("OWASP Top 10 Analysis", styles["Heading2"]))
    if owasp_coverage:
        story.append(
            Paragraph(
                f"Coverage: {owasp_coverage.get('categories_found', 0)} / "
                f"{owasp_coverage.get('total_categories', 10)} categories",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 6))
    if owasp_summary:
        summary_rows = [["Category", "Findings"]] + [
            [category, str(count)] for category, count in owasp_summary.items()
        ]
        category_table = Table(summary_rows, colWidths=[300, 200])
        category_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                ]
            )
        )
        story.append(category_table)
    else:
        story.append(Paragraph("No OWASP Top 10 mappings.", styles["Normal"]))
    story.append(Spacer(1, 12))

    if owasp_mappings:
        owasp_rows = [["Finding", "Category", "Confidence", "Evidence", "Source"]] + [
            [
                mapping.get("finding_type", "-"),
                f"{mapping.get('category_id', '-')} - {mapping.get('category_name', '-')}",
                f"{round(mapping.get('confidence', 0) * 100)}% ({mapping.get('confidence_label', '-')})",
                mapping.get("evidence", "-"),
                mapping.get("source", "-"),
            ]
            for mapping in owasp_mappings
        ]
        owasp_table = Table(owasp_rows, colWidths=[80, 110, 80, 150, 80])
        owasp_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 7),
                ]
            )
        )
        story.append(owasp_table)
        story.append(Spacer(1, 12))

    recommendations = decision_engine.get("recommendations", [])
    recommendation_groups = decision_engine.get("recommendation_groups", {})

    story.append(Paragraph("Recommendations", styles["Heading2"]))
    if recommendation_groups:
        group_rows = [["Category", "Recommendations"]] + [
            [category, str(count)] for category, count in recommendation_groups.items()
        ]
        group_table = Table(group_rows, colWidths=[300, 200])
        group_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                ]
            )
        )
        story.append(group_table)
        story.append(Spacer(1, 12))

    if recommendations:
        rec_rows = [
            ["Priority", "Recommendation", "Reason", "OWASP", "MITRE", "Impact", "Effort", "Score"]
        ] + [
            [
                rec.get("priority", "-"),
                f"{rec.get('title', '-')}\n{rec.get('remediation', '-')}",
                " + ".join(rec.get("evidence", [])) or "-",
                ", ".join(rec.get("owasp", [])) or "-",
                ", ".join(rec.get("mitre", [])) or "-",
                rec.get("impact", "-"),
                rec.get("effort", "-"),
                str(rec.get("score", "-")),
            ]
            for rec in recommendations
        ]
        rec_table = Table(rec_rows, colWidths=[55, 140, 110, 45, 45, 55, 55, 40])
        rec_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 6),
                ]
            )
        )
        story.append(rec_table)
        story.append(Spacer(1, 12))
    else:
        story.append(Paragraph("No recommendations.", styles["Normal"]))

    doc.build(story)
    return output_path
