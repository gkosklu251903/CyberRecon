import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.privilege_engine import PrivilegeEngine
from models.attack_surface import WEB_APP, AttackSurface, SurfaceAsset
from models.privilege_indicator import PLATFORM_LINUX, PLATFORM_WINDOWS, STATUS_POTENTIAL

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_detect_platform_defaults_to_linux():
    engine = PrivilegeEngine()

    assert engine.detect_platform({"current_user": "student", "sudo": {}}) == PLATFORM_LINUX


def test_detect_platform_recognizes_windows_markers():
    engine = PrivilegeEngine()

    assert engine.detect_platform({"scheduled_tasks": []}) == PLATFORM_WINDOWS


def test_load_evidence_directory_merges_all_json_files():
    engine = PrivilegeEngine()

    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")

    assert "current_user" in evidence
    assert "suid_files" in evidence
    assert "services" in evidence
    assert "cron" in evidence


def test_analyze_linux_fixture_produces_potential_indicators():
    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")

    indicators = engine.analyze("lab.local", evidence)

    assert len(indicators) == 9
    assert all(indicator.status == STATUS_POTENTIAL for indicator in indicators)
    assert all(indicator.platform == PLATFORM_LINUX for indicator in indicators)


def test_analyze_windows_fixture_produces_potential_indicators():
    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "windows")

    indicators = engine.analyze("lab.local", evidence, platform=engine.detect_platform(evidence))

    assert len(indicators) >= 4
    assert all(indicator.platform == PLATFORM_WINDOWS for indicator in indicators)


def test_indicators_are_sorted_by_risk_score_descending():
    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")

    indicators = engine.analyze("lab.local", evidence)

    scores = [indicator.risk_score for indicator in indicators]
    assert scores == sorted(scores, reverse=True)


def test_low_confidence_indicators_are_filtered_below_minimum():
    config = {"risk": {"minimum_confidence": 0.99}}
    engine = PrivilegeEngine(config=config)
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")

    indicators = engine.analyze("lab.local", evidence)

    assert indicators == []


def test_correlate_risk_uses_attack_surface_exposure_and_criticality():
    """Item 19's Ders 38-40 integration - the same indicators score higher risk against
    a more exposed/critical asset."""
    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")
    indicators = engine.analyze("lab.local", evidence)

    high_value_surface = AttackSurface(
        target="lab.local",
        assets=[SurfaceAsset(id="WEB_APP:x", type=WEB_APP, value="lab.local", exposure=95, criticality=95)],
    )
    low_value_surface = AttackSurface(
        target="lab.local",
        assets=[SurfaceAsset(id="WEB_APP:y", type=WEB_APP, value="lab.local", exposure=20, criticality=20)],
    )

    high_scored = engine.correlate_risk(list(indicators), high_value_surface)
    low_scored = engine.correlate_risk(list(indicators), low_value_surface)

    assert high_scored[0].risk_score > low_scored[0].risk_score


def test_summary_counts_by_severity():
    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")
    indicators = engine.analyze("lab.local", evidence)

    summary = engine.summary(indicators)

    assert summary["total"] == len(indicators)
    assert sum(summary["by_severity"].values()) == len(indicators)


def test_disabled_engine_returns_no_indicators():
    engine = PrivilegeEngine(config={"enabled": False})
    evidence = engine.load_evidence_directory(REPO_ROOT / "evidence" / "linux")

    assert engine.analyze("lab.local", evidence) == []


def test_collect_local_never_raises_and_returns_current_user():
    """Item 25's local collector must be safe to call in any environment - it should
    never crash even if commands like `sudo`/`getcap`/`systemctl` are unavailable."""
    engine = PrivilegeEngine()

    evidence = engine.collect_local()

    assert "current_user" in evidence
    assert isinstance(evidence.get("groups"), list)
