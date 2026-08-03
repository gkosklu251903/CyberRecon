import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.windows_analyzer import WindowsAnalyzer
from models.privilege_indicator import CONFIGURATION, FILESYSTEM, GROUP, SCHEDULED_TASK, SERVICE

CONFIG = {
    "high_privilege_groups": {"windows": ["Administrators"]},
    "elevated_contexts": {"windows": ["SYSTEM", "LocalSystem"]},
    "sensitive_paths": {"windows": ["C:\\Windows\\System32"]},
    "analyzers": {
        "users": True,
        "groups": True,
        "permissions": True,
        "services": True,
        "scheduled_tasks": True,
    },
}


def test_high_privilege_group_membership_is_flagged():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze({"current_user": "ctfuser", "groups": ["Users", "Administrators"]})

    assert len([c for c in candidates if c.category == GROUP]) == 1


def test_writable_service_running_as_system_is_flagged():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {
            "current_user": "ctfuser",
            "groups": ["Users"],
            "services": [
                {
                    "name": "CustomSvc",
                    "user": "LocalSystem",
                    "path": "C:\\App\\svc.exe",
                    "owner": "Administrators",
                    "acl": [{"identity": "Everyone", "rights": "Modify"}],
                }
            ],
        }
    )

    assert len([c for c in candidates if c.category == SERVICE]) == 1


def test_writable_scheduled_task_running_as_system_is_flagged():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {
            "current_user": "ctfuser",
            "groups": ["Users"],
            "scheduled_tasks": [
                {
                    "name": "NightlyBackup",
                    "run_as": "SYSTEM",
                    "action": "C:\\Scripts\\backup.bat",
                    "acl": [{"identity": "Users", "rights": "Write"}],
                }
            ],
        }
    )

    assert len([c for c in candidates if c.category == SCHEDULED_TASK]) == 1


def test_writable_permission_on_sensitive_path_is_configuration_category():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {
            "current_user": "ctfuser",
            "groups": [],
            "permissions": [
                {
                    "path": "C:\\Windows\\System32\\evil.dll",
                    "owner": "Administrators",
                    "acl": [{"identity": "Everyone", "rights": "FullControl"}],
                }
            ],
        }
    )

    assert len([c for c in candidates if c.category == CONFIGURATION]) == 1
    assert [c for c in candidates if c.category == FILESYSTEM] == []


def test_always_install_elevated_registry_key_is_flagged():
    """Item 14's evidence-parser-only rule for the registry."""
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {
            "registry": [
                {
                    "key": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer\\AlwaysInstallElevated",
                    "value": 1,
                }
            ]
        }
    )

    assert len(candidates) == 1
    assert candidates[0].category == CONFIGURATION


def test_registry_key_with_unexpected_value_is_not_flagged():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze(
        {
            "registry": [
                {
                    "key": "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer\\AlwaysInstallElevated",
                    "value": 0,
                }
            ]
        }
    )

    assert candidates == []


def test_unknown_registry_key_is_ignored():
    analyzer = WindowsAnalyzer(CONFIG)

    candidates = analyzer.analyze({"registry": [{"key": "HKLM\\SOFTWARE\\SomeVendor\\Setting", "value": 1}]})

    assert candidates == []


def test_full_offline_fixture_produces_expected_indicators():
    """Item 25's offline evidence mode against the bundled Windows sample fixtures."""
    from core.privilege.privilege_engine import PrivilegeEngine

    engine = PrivilegeEngine()
    evidence = engine.load_evidence_directory(Path(__file__).resolve().parents[2] / "evidence" / "windows")
    analyzer = WindowsAnalyzer(engine.config)

    candidates = analyzer.analyze(evidence)

    assert len(candidates) >= 4
