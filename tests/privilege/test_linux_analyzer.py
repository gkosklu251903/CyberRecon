import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.linux_analyzer import LinuxAnalyzer
from models.privilege_indicator import CAPABILITY, GROUP, SUDO, SUID

CONFIG = {
    "high_privilege_groups": {"linux": ["sudo", "docker"]},
    "sudo": {
        "full_access_patterns": ["(ALL) ALL"],
        "risky_binaries": ["vim", "find"],
    },
    "suid": {
        "expected_binaries": ["/usr/bin/passwd", "/usr/bin/sudo"],
        "risky_binaries": ["find", "vim"],
    },
    "risky_capabilities": ["cap_setuid"],
    "elevated_contexts": {"linux": ["root"]},
    "analyzers": {
        "users": True,
        "groups": True,
        "permissions": True,
        "sudo": True,
        "suid": True,
        "capabilities": True,
        "services": True,
        "scheduled_tasks": True,
    },
}


def test_high_privilege_group_membership_is_flagged():
    """Item 7's worked example."""
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze({"current_user": "student", "groups": ["student", "docker"]})

    group_candidates = [c for c in candidates if c.category == GROUP]
    assert len(group_candidates) == 1
    assert group_candidates[0].matched_known_risk is True


def test_ordinary_group_is_not_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze({"current_user": "student", "groups": ["student", "developers"]})

    assert [c for c in candidates if c.category == GROUP] == []


def test_full_access_sudo_entry_is_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze({"current_user": "student", "sudo": {"entries": ["(ALL) ALL"]}})

    sudo_candidates = [c for c in candidates if c.category == SUDO]
    assert len(sudo_candidates) == 1


def test_risky_binary_sudo_entry_is_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {"current_user": "student", "sudo": {"entries": ["(ALL) NOPASSWD: /usr/bin/vim"]}}
    )

    assert len([c for c in candidates if c.category == SUDO]) == 1


def test_restricted_sudo_entry_is_not_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {"current_user": "student", "sudo": {"entries": ["(ALL) /usr/bin/cat /var/log/app.log"]}}
    )

    assert [c for c in candidates if c.category == SUDO] == []


def test_expected_suid_binary_is_not_flagged():
    """Item 9's explicit rule: passwd/sudo are expected SUID by default, low-interest."""
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze({"suid_files": [{"path": "/usr/bin/passwd", "owner": "root"}]})

    assert [c for c in candidates if c.category == SUID] == []


def test_unexpected_suid_binary_is_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze({"suid_files": [{"path": "/usr/bin/find", "owner": "root"}]})

    suid_candidates = [c for c in candidates if c.category == SUID]
    assert len(suid_candidates) == 1
    assert suid_candidates[0].matched_known_risk is True


def test_risky_capability_is_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {"capabilities": [{"path": "/usr/bin/python3.9", "capabilities": ["cap_setuid+ep"]}]}
    )

    assert len([c for c in candidates if c.category == CAPABILITY]) == 1


def test_non_risky_capability_is_not_flagged():
    analyzer = LinuxAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {"capabilities": [{"path": "/usr/bin/ping", "capabilities": ["cap_net_raw+ep"]}]}
    )

    assert [c for c in candidates if c.category == CAPABILITY] == []


def test_disabled_analyzer_produces_no_candidates_for_that_section():
    config = {**CONFIG, "analyzers": {**CONFIG["analyzers"], "groups": False}}
    analyzer = LinuxAnalyzer(config)

    candidates = analyzer.analyze({"current_user": "student", "groups": ["docker"]})

    assert [c for c in candidates if c.category == GROUP] == []


def test_full_offline_fixture_produces_expected_indicator_count():
    """Item 25's offline evidence mode, exercised against the bundled sample fixtures."""
    from core.privilege.privilege_engine import PrivilegeEngine

    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(Path(__file__).resolve().parents[2] / "evidence" / "linux")
    analyzer = LinuxAnalyzer(engine.config)

    candidates = analyzer.analyze(evidence)

    assert len(candidates) == 9
