import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from reporting.report_model import Report


def _sample_report(**overrides):
    base = {
        "target": "example.com",
        "url": "https://example.com",
        "http": {"status": 200, "server": "nginx"},
        "asset_summary": {"host": "example.com", "open_ports": [443], "technologies": ["nginx"]},
        "graph": {"top_risk_nodes": [], "attack_paths": []},
        "decision_engine": {
            "priority_findings": [
                {
                    "title": "Missing CSP",
                    "category": "Header",
                    "severity": "Low",
                    "confidence": 80,
                    "risk": {"score": 20},
                },
                {
                    "title": "Missing Auth",
                    "category": "API",
                    "severity": "High",
                    "confidence": 90,
                    "risk": {"score": 70},
                },
            ],
            "mitre_tactic_summary": {"Initial Access": 1},
            "mitre_mappings": [],
            "owasp_category_summary": {"A05": 2},
            "owasp_coverage": {"categories_found": 1, "total_categories": 10},
            "owasp_mappings": [],
            "recommendations": [{"title": "Add CSP header", "remediation": "Add a CSP header."}],
        },
        "asset_correlation": [],
        "security_posture": {
            "security_posture": {
                "score": 74,
                "grade": "C",
                "risk": "MEDIUM",
                "trend": "STABLE",
                "decision_priority": "MEDIUM",
            },
            "findings": {"Critical": 0, "High": 1, "Medium": 0, "Low": 1, "Info": 0},
            "lifecycle": {"new": 2, "persistent": 0, "resolved": 0},
            "breakdown": [],
            "categories": {},
            "priority_recommendations": [],
        },
        "historical": {"available": False},
        "plugin_results": [],
    }
    base.update(overrides)
    return base


def test_from_scan_report_populates_every_section():
    model = Report.from_scan_report(_sample_report())

    assert model.target == "example.com"
    assert model.metadata.target == "example.com"
    assert model.metadata.tool == "CyberRecon"
    assert len(model.findings) == 2
    assert model.security_posture["security_posture"]["score"] == 74
    assert model.mitre_mapping["tactic_summary"] == {"Initial Access": 1}
    assert model.owasp_mapping["category_summary"] == {"A05": 2}
    assert model.recommendations[0]["title"] == "Add CSP header"


def test_executive_summary_narrative_counts_all_findings():
    model = Report.from_scan_report(_sample_report())

    assert model.executive_summary["narrative"] == "The assessment identified 2 findings."
    assert model.executive_summary["severity_counts"]["High"] == 1
    assert model.executive_summary["security_score"] == 74
    assert model.executive_summary["grade"] == "C"


def test_historical_analysis_reports_improving_summary_sentence():
    historical = {
        "available": True,
        "previous_scan": {"risk_score": 81},
        "current_scan": {"risk_score": 52},
        "risk_trend": {"trend": "IMPROVING", "delta": -29},
        "new_findings_count": 1,
        "resolved_findings_count": 4,
        "persistent_findings_count": 3,
    }
    model = Report.from_scan_report(_sample_report(historical=historical))

    assert model.historical_analysis["summary_sentence"] == "Risk decreased by 29 points."
    assert model.executive_summary["trend_sentence"] == "Risk trend is improving."


def test_historical_analysis_unavailable_when_no_prior_scans():
    model = Report.from_scan_report(_sample_report())

    assert model.historical_analysis.get("available") is False
    assert "No historical trend" in model.executive_summary["trend_sentence"]


def test_to_dict_excludes_raw_unless_requested():
    model = Report.from_scan_report(_sample_report())

    assert "raw" not in model.to_dict()
    assert "raw" in model.to_dict(include_raw=True)
    assert model.to_dict(include_raw=True)["raw"]["target"] == "example.com"


def test_compute_hash_is_stable_regardless_of_timestamp():
    model_a = Report.from_scan_report(_sample_report())
    model_b = Report.from_scan_report(_sample_report())

    # Two independently-built models over identical underlying data hash the same, even
    # though each got its own report_id/generated_at timestamp.
    assert model_a.integrity_hash == model_b.integrity_hash


def test_compute_hash_changes_when_findings_change():
    model_a = Report.from_scan_report(_sample_report())
    changed = _sample_report()
    changed["decision_engine"]["priority_findings"][0]["severity"] = "Critical"
    model_b = Report.from_scan_report(changed)

    assert model_a.integrity_hash != model_b.integrity_hash
