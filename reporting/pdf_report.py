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

    doc.build(story)
    return output_path
