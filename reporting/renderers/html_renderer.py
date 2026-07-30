from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from jinja2 import Environment, FileSystemLoader, select_autoescape

from reporting.renderers.base_renderer import BaseRenderer
from reporting.report_model import Report

TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "templates"

# Ders 37 item 18 - severity -> color, so a reader's eye is drawn to Critical/High
# findings without reading every row. Same five-level vocabulary as everywhere else in
# the codebase (models/finding_lifecycle.py, config/risk.yaml's severity_points, ...).
SEVERITY_COLORS = {
    "Critical": "#7a1223",
    "High": "#c0392b",
    "Medium": "#d68910",
    "Low": "#2e86c1",
    "Info": "#7f8c8d",
    # Security Posture's separate risk-label vocabulary (Ders 34) also gets a color.
    "CRITICAL": "#7a1223",
    "HIGH": "#c0392b",
    "MEDIUM": "#d68910",
    "LOW": "#2e86c1",
    "INFO": "#7f8c8d",
}


class HTMLRenderer(BaseRenderer):
    """Ders 37 item 4/17 - renders the unified Report Model through templates/report.html
    (Jinja2, not HTML embedded in Python - item 17). Distinct from
    reporting.html_report.save_html_report (the pre-Ders-37 deep per-module technical
    dump), which keeps working unchanged for callers that want that level of detail."""

    extension = "html"

    def __init__(self, templates_dir: Optional[Path] = None) -> None:
        self.env = Environment(
            loader=FileSystemLoader(str(templates_dir or TEMPLATES_DIR)),
            autoescape=select_autoescape(["html"]),
        )
        self.env.filters["severity_color"] = lambda value: SEVERITY_COLORS.get(str(value), "#7f8c8d")

    def render(self, report: Report) -> str:
        template = self.env.get_template("report.html")
        return template.render(
            report=report.to_dict(),
            integrity_algorithm="sha256",
            generated_at=datetime.now(timezone.utc).isoformat(),
        )
