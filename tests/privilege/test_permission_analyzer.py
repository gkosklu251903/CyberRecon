import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.permission_analyzer import PermissionAnalyzer

CONFIG = {
    "sensitive_paths": {"linux": ["/etc/sudoers", "/etc/cron.d"], "windows": ["C:\\Windows\\System32"]},
    "elevated_contexts": {"linux": ["root"], "windows": ["SYSTEM", "LocalSystem"]},
}


def test_world_writable_linux_file_is_writable_by_anyone():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux(
        {"path": "/etc/cron.d", "owner": "root", "group": "root", "mode": "0777"}, "student", ["student"]
    )

    assert permission.writable_by_current_user is True
    assert permission.sensitive is True


def test_group_writable_linux_file_requires_matching_group():
    analyzer = PermissionAnalyzer(CONFIG)

    writable = analyzer.normalize_linux(
        {"path": "/opt/backup.sh", "owner": "root", "group": "student", "mode": "0664"},
        "student",
        ["student"],
    )
    not_writable = analyzer.normalize_linux(
        {"path": "/opt/backup.sh", "owner": "root", "group": "other", "mode": "0664"}, "student", ["student"]
    )

    assert writable.writable_by_current_user is True
    assert not_writable.writable_by_current_user is False


def test_owner_writable_linux_file_requires_matching_owner():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux(
        {"path": "/home/student/notes.txt", "owner": "student", "group": "student", "mode": "0644"},
        "student",
        ["student"],
    )

    assert permission.writable_by_current_user is True


def test_read_only_linux_file_is_not_writable():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux(
        {"path": "/etc/sudoers", "owner": "root", "group": "root", "mode": "0440"}, "student", ["student"]
    )

    assert permission.writable_by_current_user is False
    assert permission.sensitive is True


def test_explicit_writable_flag_is_trusted_directly():
    """Item 16's normalization also accepts already-normalized evidence (e.g. from a live
    collector that already checked os.access) without an owner/mode present."""
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux({"path": "/opt/x", "writable_by_current_user": True}, "student", [])

    assert permission.writable_by_current_user is True
    assert permission.is_direct_evidence is True


def test_no_mode_and_no_explicit_flag_is_inferred_not_writable():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux({"path": "/opt/x"}, "student", [])

    assert permission.writable_by_current_user is False
    assert permission.is_direct_evidence is False


def test_elevated_context_matches_configured_owner():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_linux(
        {"path": "/opt/agent", "owner": "root", "group": "root", "mode": "0755"}, "student", []
    )

    assert permission.elevated_context is True


def test_windows_acl_write_rights_for_current_user_is_writable():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_windows(
        {
            "path": "C:\\App\\svc.exe",
            "owner": "Administrators",
            "acl": [{"identity": "Everyone", "rights": "Modify"}],
        },
        "ctfuser",
        ["Users"],
    )

    assert permission.writable_by_current_user is True


def test_windows_acl_without_write_rights_is_not_writable():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_windows(
        {
            "path": "C:\\App\\svc.exe",
            "owner": "Administrators",
            "acl": [{"identity": "Everyone", "rights": "Read"}],
        },
        "ctfuser",
        ["Users"],
    )

    assert permission.writable_by_current_user is False


def test_windows_sensitive_path_detection():
    analyzer = PermissionAnalyzer(CONFIG)

    permission = analyzer.normalize_windows(
        {"path": "C:\\Windows\\System32\\evil.dll", "owner": "Administrators", "acl": []}, "ctfuser", []
    )

    assert permission.sensitive is True
