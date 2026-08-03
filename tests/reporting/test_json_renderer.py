import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.renderers.json_renderer import JSONRenderer
from reporting.report_model import Report


def _sample_report():
    return Report.from_scan_report(
        {
            "target": "example.com",
            "url": "https://example.com",
            "http": {"status": 200, "server": "nginx"},
            "asset_summary": {"host": "example.com"},
            "graph": {},
            "decision_engine": {"priority_findings": [], "recommendations": []},
            "asset_correlation": [],
            "security_posture": {
                "security_posture": {
                    "score": 90,
                    "grade": "A",
                    "risk": "LOW",
                    "trend": "STABLE",
                    "decision_priority": "LOW",
                },
                "findings": {},
                "lifecycle": {},
                "breakdown": [],
            },
            "historical": {"available": False},
            "plugin_results": [],
        }
    )


def test_render_produces_valid_json_with_expected_top_level_keys():
    payload = json.loads(JSONRenderer().render(_sample_report()))

    assert payload["target"] == "example.com"
    assert payload["executive_summary"]["grade"] == "A"
    assert "raw" not in payload


def test_include_raw_adds_the_full_technical_dump():
    payload = json.loads(JSONRenderer(include_raw=True).render(_sample_report()))

    assert "raw" in payload
    assert payload["raw"]["target"] == "example.com"


def test_save_writes_a_json_file(tmp_path):
    output_path = JSONRenderer().save(_sample_report(), tmp_path / "scan_001.json")

    assert output_path.exists()
    payload = json.loads(output_path.read_text(encoding="utf-8"))
    assert payload["target"] == "example.com"
