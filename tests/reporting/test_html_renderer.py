import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.renderers.html_renderer import SEVERITY_COLORS, HTMLRenderer
from reporting.report_model import Report


def _sample_report():
    return Report.from_scan_report(
        {
            "target": "example.com",
            "url": "https://example.com",
            "http": {"status": 200, "server": "nginx"},
            "asset_summary": {"host": "example.com"},
            "graph": {},
            "decision_engine": {
                "priority_findings": [
                    {
                        "title": "Missing Auth",
                        "category": "API",
                        "severity": "High",
                        "confidence": 90,
                        "risk": {"score": 70},
                    }
                ],
                "recommendations": [{"title": "Add auth", "remediation": "Add authentication."}],
            },
            "asset_correlation": [],
            "security_posture": {
                "security_posture": {
                    "score": 58,
                    "grade": "F",
                    "risk": "HIGH",
                    "trend": "DEGRADING",
                    "decision_priority": "HIGH",
                },
                "findings": {"Critical": 0, "High": 1, "Medium": 0, "Low": 0, "Info": 0},
                "lifecycle": {"new": 1, "persistent": 0, "resolved": 0},
                "breakdown": [{"name": "risk", "label": "Risk Distribution", "points": 10, "max_points": 25}],
            },
            "historical": {"available": False},
            "plugin_results": [],
        }
    )


def test_render_includes_target_and_score():
    html = HTMLRenderer().render(_sample_report())

    assert "example.com" in html
    assert "58/100" in html
    assert "Add auth" in html


def test_render_uses_template_file_not_inline_html():
    """Ders 37 item 17 - Python code doesn't embed the HTML; it's loaded from
    templates/report.html via Jinja2's FileSystemLoader."""
    renderer = HTMLRenderer()

    assert renderer.env.loader is not None
    template_source = renderer.env.loader.get_source(renderer.env, "report.html")[0]
    assert "<html" in template_source


def test_severity_color_filter_matches_high_severity():
    html = HTMLRenderer().render(_sample_report())

    assert SEVERITY_COLORS["High"] in html


def test_save_writes_an_html_file(tmp_path):
    output_path = HTMLRenderer().save(_sample_report(), tmp_path / "scan_001.html")

    assert output_path.exists()
    assert "example.com" in output_path.read_text(encoding="utf-8")
