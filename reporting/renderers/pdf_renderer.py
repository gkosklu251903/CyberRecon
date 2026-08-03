from __future__ import annotations

from io import BytesIO
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from reporting.renderers.base_renderer import BaseRenderer
from reporting.report_model import Report

TABLE_STYLE = TableStyle(
    [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f3f7fb")),
        ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("BOX", (0, 0), (-1, -1), 0.25, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
)


def _dash(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, list):
        return ", ".join(str(item) for item in value) if value else "-"
    return str(value)


def _key_value_table(mapping: Dict[str, Any], col_widths=(160, 340)) -> Table:
    table = Table([[str(key), _dash(value)] for key, value in mapping.items()], colWidths=list(col_widths))
    table.setStyle(TABLE_STYLE)
    return table


class PDFRenderer(BaseRenderer):
    """Ders 37 items 15/16 - a fixed cover -> executive summary -> ... -> appendix
    structure built with ReportLab (item 16's reasons: Python-native, tables, headings,
    page numbers). Distinct from reporting.pdf_report.save_pdf_report (the pre-Ders-37
    deep per-module technical dump), which keeps working unchanged."""

    extension = "pdf"

    def render(self, report: Report) -> bytes:
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, title=f"CyberRecon Report - {report.target}")
        styles = getSampleStyleSheet()
        story: List[Any] = []

        payload = report.to_dict()

        self._cover(story, styles, payload)
        self._executive_summary(story, styles, payload)
        self._security_posture(story, styles, payload)
        self._risk_analysis(story, styles, payload)
        self._attack_surface(story, styles, payload)
        self._ctf_progress(story, styles, payload)
        self._privilege_escalation(story, styles, payload)
        self._decisions(story, styles, payload)
        self._findings(story, styles, payload)
        self._mitre_mapping(story, styles, payload)
        self._owasp_mapping(story, styles, payload)
        self._historical_analysis(story, styles, payload)
        self._recommendations(story, styles, payload)
        self._appendix(story, styles, payload)

        doc.build(story)
        return buffer.getvalue()

    def _cover(self, story, styles, payload) -> None:
        metadata = payload["metadata"]
        story.append(Paragraph("CyberRecon Security Assessment", styles["Title"]))
        story.append(Spacer(1, 12))
        story.append(
            _key_value_table(
                {
                    "Target": payload["target"],
                    "Report ID": metadata["report_id"],
                    "Generated": metadata["generated_at"],
                    "Tool": f"{metadata['tool']} v{metadata['version']}",
                }
            )
        )
        story.append(PageBreak())

    def _executive_summary(self, story, styles, payload) -> None:
        summary = payload["executive_summary"]
        story.append(Paragraph("Executive Summary", styles["Heading1"]))
        story.append(Paragraph(summary.get("narrative", ""), styles["Normal"]))
        story.append(Paragraph(summary.get("trend_sentence", ""), styles["Normal"]))
        story.append(Spacer(1, 8))
        story.append(
            _key_value_table(
                {
                    "Security Score": f"{summary.get('security_score', '-')}/100",
                    "Grade": summary.get("grade"),
                    "Risk": summary.get("risk"),
                    "Trend": summary.get("trend"),
                }
            )
        )
        story.append(Spacer(1, 8))
        severity_counts = summary.get("severity_counts") or {}
        if severity_counts:
            rows = [["Severity", "Count"]] + [[level, str(count)] for level, count in severity_counts.items()]
            table = Table(rows, colWidths=[200, 200])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        story.append(PageBreak())

    def _security_posture(self, story, styles, payload) -> None:
        posture_payload = payload["security_posture"] or {}
        posture = posture_payload.get("security_posture", {})
        story.append(Paragraph("Security Posture", styles["Heading1"]))
        story.append(
            _key_value_table(
                {
                    "Score": f"{posture.get('score', '-')}/100",
                    "Grade": posture.get("grade"),
                    "Risk": posture.get("risk"),
                    "Trend": posture.get("trend"),
                    "Decision Priority": posture.get("decision_priority"),
                }
            )
        )
        story.append(Spacer(1, 8))
        breakdown = posture_payload.get("breakdown") or []
        if breakdown:
            rows = [["Factor", "Points"]] + [
                [factor["label"], f"{factor['points']}/{factor['max_points']}"] for factor in breakdown
            ]
            table = Table(rows, colWidths=[260, 140])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        story.append(PageBreak())

    def _risk_analysis(self, story, styles, payload) -> None:
        story.append(Paragraph("Risk Analysis", styles["Heading1"]))
        correlations = payload.get("correlations") or []
        if correlations:
            rows = [["Asset", "Correlation Score", "Priority"]] + [
                [asset.get("asset"), str(asset.get("correlation_score")), asset.get("priority")]
                for asset in correlations
            ]
            table = Table(rows, colWidths=[220, 140, 140])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        else:
            story.append(Paragraph("No correlated risk detected.", styles["Normal"]))
        story.append(PageBreak())

    def _attack_surface(self, story, styles, payload) -> None:
        attack_surface = payload.get("attack_surface") or {}
        asset_summary = attack_surface.get("asset_summary") or {}
        story.append(Paragraph("Attack Surface", styles["Heading1"]))
        story.append(
            _key_value_table(
                {
                    "Host": asset_summary.get("host"),
                    "Open Ports": asset_summary.get("open_ports"),
                    "Technologies": asset_summary.get("technologies"),
                }
            )
        )
        top_risk_nodes = attack_surface.get("top_risk_nodes") or []
        if top_risk_nodes:
            story.append(Spacer(1, 8))
            rows = [["Name", "Type", "Score"]] + [
                [node.get("name"), node.get("type"), str(node.get("score"))] for node in top_risk_nodes
            ]
            table = Table(rows, colWidths=[220, 140, 140])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        story.append(PageBreak())

    def _ctf_progress(self, story, styles, payload) -> None:
        """Ders 41 item 32's "CyberRecon CTF Report" section - Progress percentage,
        Evidence count, Flag Candidates count, Risk Summary. CTF/lab-focused, so this
        section only ever shows masked flag values (item 30 - never the flag itself)."""
        ctf = payload.get("ctf") or {}
        progress = ctf.get("progress") or {}
        story.append(Paragraph("CTF Progress", styles["Heading1"]))
        story.append(
            Paragraph(
                f"Progress: {progress.get('percent', 0)}% "
                f"({progress.get('completed', 0)}/{progress.get('total', 0)} stages completed)",
                styles["Normal"],
            )
        )
        stages = progress.get("stages") or {}
        if stages:
            story.append(Spacer(1, 8))
            rows = [["Stage", "Status"]] + [
                [stage.replace("_", " ").title(), status] for stage, status in stages.items()
            ]
            table = Table(rows, colWidths=[260, 140])
            table.setStyle(TABLE_STYLE)
            story.append(table)

        story.append(Spacer(1, 8))
        story.append(Paragraph(f"Evidence Items: {len(ctf.get('evidence') or [])}", styles["Normal"]))

        flag_candidates = ctf.get("flag_candidates") or []
        story.append(Spacer(1, 8))
        story.append(Paragraph(f"Flag Candidates: {len(flag_candidates)}", styles["Normal"]))
        if flag_candidates:
            rows = [["Location", "Confidence", "Masked Value"]] + [
                [flag.get("location", "-"), flag.get("confidence_label", "-"), flag.get("masked_value", "-")]
                for flag in flag_candidates
            ]
            table = Table(rows, colWidths=[180, 100, 160])
            table.setStyle(TABLE_STYLE)
            story.append(table)

        risk_summary = ctf.get("risk_summary") or {}
        if risk_summary:
            story.append(Spacer(1, 8))
            rows = [["Severity", "Count"]] + [[level, str(count)] for level, count in risk_summary.items()]
            table = Table(rows, colWidths=[200, 200])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        story.append(PageBreak())

    def _privilege_escalation(self, story, styles, payload) -> None:
        """Ders 42 item 28's "Privilege Escalation Intelligence" section - platform/user,
        severity breakdown, and the highest-risk indicators. Skipped entirely for a
        normal web-scan report (`privilege` is only ever populated by the standalone
        `privilege analyze` CLI command)."""
        privilege = payload.get("privilege") or {}
        indicators = privilege.get("indicators") or []
        if not indicators:
            return

        story.append(Paragraph("Privilege Escalation Intelligence", styles["Heading1"]))
        story.append(
            _key_value_table(
                {
                    "Platform": privilege.get("platform"),
                    "User": privilege.get("user"),
                    "Indicators": len(indicators),
                }
            )
        )

        by_severity = (privilege.get("summary") or {}).get("by_severity") or {}
        if by_severity:
            story.append(Spacer(1, 8))
            rows = [["Severity", "Count"]] + [[level, str(count)] for level, count in by_severity.items()]
            table = Table(rows, colWidths=[200, 200])
            table.setStyle(TABLE_STYLE)
            story.append(table)

        story.append(Spacer(1, 8))
        story.append(Paragraph("Top Indicators", styles["Heading2"]))
        rows = [["Category", "Title", "Severity", "Confidence", "Risk"]] + [
            [
                indicator.get("category", "-"),
                indicator.get("title", "-"),
                indicator.get("severity", "-"),
                indicator.get("confidence_label", "-"),
                str(indicator.get("risk_score", "-")),
            ]
            for indicator in indicators[:10]
        ]
        table = Table(rows, colWidths=[80, 220, 70, 80, 50])
        table.setStyle(TABLE_STYLE)
        story.append(table)
        story.append(Spacer(1, 8))
        story.append(
            Paragraph(
                "Every indicator above is a POTENTIAL configuration/permission finding, not a confirmed "
                "privilege escalation - CyberRecon reports what it observed, it does not run or confirm an exploit.",
                styles["Normal"],
            )
        )
        story.append(PageBreak())

    def _decisions(self, story, styles, payload) -> None:
        """Ders 43 items 31/32's "Decision Engine 2.0" section - the ranked, scored
        Decision list plus each one's top explanation. Skipped entirely unless the caller
        populated `report["decisions"]` (e.g. `decision analyze --report`)."""
        decisions = (payload.get("decisions") or {}).get("items") or []
        if not decisions:
            return

        story.append(Paragraph("Decision Engine 2.0 - Top Priorities", styles["Heading1"]))
        rows = [["Priority", "ID", "Score", "Category", "Title"]] + [
            [
                decision.get("priority", "-"),
                decision.get("id", "-"),
                str(decision.get("score", "-")),
                decision.get("category", "-"),
                decision.get("title", "-"),
            ]
            for decision in decisions[:15]
        ]
        table = Table(rows, colWidths=[60, 45, 45, 90, 260])
        table.setStyle(TABLE_STYLE)
        story.append(table)

        story.append(Spacer(1, 8))
        story.append(Paragraph("Why (top decision)", styles["Heading2"]))
        top = decisions[0]
        story.append(Paragraph(top.get("reason", "-"), styles["Normal"]))
        story.append(Spacer(1, 4))
        story.append(Paragraph(f"Recommended: {top.get('next_action_detail', '-')}", styles["Normal"]))

        story.append(Spacer(1, 8))
        story.append(
            Paragraph(
                "Every recommendation above is a safe analysis step - CyberRecon never exploits "
                "anything it decides to prioritize.",
                styles["Normal"],
            )
        )
        story.append(PageBreak())

    def _findings(self, story, styles, payload) -> None:
        findings = payload.get("findings") or []
        story.append(Paragraph("Findings", styles["Heading1"]))
        if findings:
            rows = [["Title", "Severity", "Confidence", "Category"]] + [
                [
                    finding.get("title", "-"),
                    finding.get("severity", "-"),
                    _dash(finding.get("confidence")),
                    finding.get("category", "-"),
                ]
                for finding in findings
            ]
            table = Table(rows, colWidths=[220, 80, 80, 120])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        else:
            story.append(Paragraph("No findings recorded.", styles["Normal"]))
        story.append(PageBreak())

    def _mitre_mapping(self, story, styles, payload) -> None:
        mitre = payload.get("mitre_mapping") or {}
        tactic_summary = mitre.get("tactic_summary") or {}
        story.append(Paragraph("MITRE ATT&CK Mapping", styles["Heading1"]))
        if tactic_summary:
            rows = [["Tactic", "Findings"]] + [
                [tactic, str(count)] for tactic, count in tactic_summary.items()
            ]
            table = Table(rows, colWidths=[300, 200])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        else:
            story.append(Paragraph("No MITRE ATT&CK mappings.", styles["Normal"]))
        story.append(PageBreak())

    def _owasp_mapping(self, story, styles, payload) -> None:
        owasp = payload.get("owasp_mapping") or {}
        category_summary = owasp.get("category_summary") or {}
        story.append(Paragraph("OWASP Top 10 Mapping", styles["Heading1"]))
        if category_summary:
            rows = [["Category", "Findings"]] + [
                [category, str(count)] for category, count in category_summary.items()
            ]
            table = Table(rows, colWidths=[300, 200])
            table.setStyle(TABLE_STYLE)
            story.append(table)
        else:
            story.append(Paragraph("No OWASP Top 10 mappings.", styles["Normal"]))
        story.append(PageBreak())

    def _historical_analysis(self, story, styles, payload) -> None:
        historical = payload.get("historical_analysis") or {}
        story.append(Paragraph("Historical Analysis", styles["Heading1"]))
        if historical.get("available"):
            story.append(Paragraph(historical.get("summary_sentence") or "", styles["Normal"]))
            story.append(Spacer(1, 8))
            story.append(
                _key_value_table(
                    {
                        "Previous Risk": historical.get("previous_scan", {}).get("risk_score"),
                        "Current Risk": historical.get("current_scan", {}).get("risk_score"),
                        "Trend": historical.get("risk_trend", {}).get("trend"),
                        "New Findings": historical.get("new_findings_count"),
                        "Resolved Findings": historical.get("resolved_findings_count"),
                        "Persistent Findings": historical.get("persistent_findings_count"),
                    }
                )
            )
        else:
            story.append(Paragraph("Not enough scan history for this target yet.", styles["Normal"]))
        story.append(PageBreak())

    def _recommendations(self, story, styles, payload) -> None:
        recommendations = payload.get("recommendations") or []
        story.append(Paragraph("Priority Recommendations", styles["Heading1"]))
        if recommendations:
            for index, rec in enumerate(recommendations, start=1):
                story.append(
                    Paragraph(
                        f"{index}. <b>{rec.get('title', '-')}</b> - {rec.get('remediation', '-')}",
                        styles["Normal"],
                    )
                )
        else:
            story.append(Paragraph("No recommendations available.", styles["Normal"]))
        story.append(PageBreak())

    def _appendix(self, story, styles, payload) -> None:
        story.append(Paragraph("Appendix", styles["Heading1"]))
        story.append(
            _key_value_table(
                {
                    "Report ID": payload["metadata"]["report_id"],
                    "Integrity Hash (SHA-256)": payload.get("integrity_hash"),
                    "Plugins Executed": len(payload.get("plugins") or []),
                }
            )
        )
