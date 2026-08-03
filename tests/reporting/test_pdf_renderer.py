import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.renderers.pdf_renderer import PDFRenderer
from reporting.report_model import Report


def _sample_report():
    return Report.from_scan_report(
        {
            "target": "example.com",
            "url": "https://example.com",
            "http": {"status": 200, "server": "nginx"},
            "asset_summary": {"host": "example.com"},
            "graph": {"top_risk_nodes": []},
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
                "mitre_tactic_summary": {},
                "mitre_mappings": [],
                "owasp_category_summary": {},
                "owasp_coverage": {},
                "owasp_mappings": [],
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
                "breakdown": [],
            },
            "historical": {"available": False},
            "plugin_results": [],
        }
    )


def test_render_produces_pdf_bytes():
    payload = PDFRenderer().render(_sample_report())

    assert isinstance(payload, bytes)
    assert payload.startswith(b"%PDF")


def test_save_writes_a_pdf_file(tmp_path):
    output_path = PDFRenderer().save(_sample_report(), tmp_path / "scan_001.pdf")

    assert output_path.exists()
    assert output_path.read_bytes().startswith(b"%PDF")
