import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.ctf.ctf_engine import CTFEngine
from core.ctf.session_manager import SessionManager
from models.attack_surface import DOMAIN, PORT, AttackSurface, SurfaceAsset


def _surface(target="example.com"):
    domain = SurfaceAsset(id="domain:example.com", type=DOMAIN, value=target, exposure=100, criticality=50)
    port = SurfaceAsset(id="port:80", type=PORT, value="80", parent="domain:example.com")
    return AttackSurface(target=target, assets=[domain, port])


def _engine(tmp_path):
    return CTFEngine(session_manager=SessionManager(directory=tmp_path))


def test_build_session_creates_a_new_session_with_evidence_and_progress(tmp_path):
    engine = _engine(tmp_path)

    session = engine.build_session(
        "example.com",
        attack_surface=_surface(),
        secret_intelligence={
            "secrets": [{"type": "API_KEY", "location": "HTML:5", "confidence": 0.8, "severity": "CRITICAL"}]
        },
        vulnerability_matches=[
            {
                "asset": "example.com",
                "technology": "Nginx",
                "cve_id": "CVE-2021-23017",
                "confidence": 0.9,
                "severity": "CRITICAL",
            }
        ],
    )

    assert session.id.startswith("CTF-")
    assert session.evidence_count > 0
    assert session.progress["completed"] > 0


def test_build_session_resume_merges_instead_of_replacing(tmp_path):
    """Item 25's rule: resuming must not lose evidence a rescan didn't happen to
    re-detect."""
    engine = _engine(tmp_path)
    session = engine.build_session(
        "example.com",
        attack_surface=_surface(),
        secret_intelligence={
            "secrets": [{"type": "API_KEY", "location": "HTML:5", "confidence": 0.8, "severity": "CRITICAL"}]
        },
    )
    first_count = session.evidence_count

    resumed = engine.build_session("example.com", attack_surface=_surface(), session_id=session.id)

    assert resumed.id == session.id
    assert resumed.evidence_count == first_count


def test_add_manual_evidence_appends_and_updates_progress(tmp_path):
    engine = _engine(tmp_path)
    session = engine.build_session("example.com", attack_surface=_surface())
    before = session.progress["completed"]

    item = engine.add_manual_evidence(session, "PRIVILEGE_ESCALATION", "Writable service config found")

    assert item.source == "USER"
    assert session.progress["completed"] == before + 1


def test_evidence_summary_counts_by_type(tmp_path):
    engine = _engine(tmp_path)
    session = engine.build_session(
        "example.com",
        attack_surface=_surface(),
        vulnerability_matches=[
            {
                "asset": "example.com",
                "technology": "Nginx",
                "cve_id": "CVE-1",
                "confidence": 0.9,
                "severity": "HIGH",
            }
        ],
    )

    summary = engine.evidence_summary(session)

    assert summary["ports"] == 1
    assert summary["vulnerabilities"] == 1


def test_risk_summary_counts_by_severity(tmp_path):
    engine = _engine(tmp_path)
    session = engine.build_session(
        "example.com",
        vulnerability_matches=[
            {
                "asset": "example.com",
                "technology": "Nginx",
                "cve_id": "CVE-1",
                "confidence": 0.9,
                "severity": "CRITICAL",
            },
            {
                "asset": "example.com",
                "technology": "Apache",
                "cve_id": "CVE-2",
                "confidence": 0.7,
                "severity": "HIGH",
            },
        ],
    )

    risk = engine.risk_summary(session)

    assert risk["Critical"] == 1
    assert risk["High"] == 1


def test_chain_and_timeline_and_graph_are_available_for_a_session(tmp_path):
    engine = _engine(tmp_path)
    session = engine.build_session("example.com", attack_surface=_surface())

    assert isinstance(engine.chain_for(session), list)
    assert isinstance(engine.timeline_for(session), list)
    graph = engine.graph_for(session)
    assert "nodes" in graph and "edges" in graph
