import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.service_analyzer import ServiceAnalyzer

CONFIG = {"elevated_contexts": {"linux": ["root"], "windows": ["SYSTEM", "LocalSystem"]}}


def test_root_service_with_writable_binary_is_flagged():
    """Item 12's worked example: a service running as root whose binary the current user
    can write to."""
    analyzer = ServiceAnalyzer(CONFIG)
    services = [
        {
            "name": "backup-agent",
            "user": "root",
            "path": "/opt/agent/run.sh",
            "owner": "root",
            "group": "root",
            "mode": "0666",
        }
    ]

    candidates = analyzer.analyze_linux(services, "student", ["student"])

    assert len(candidates) == 1
    assert candidates[0].service_name == "backup-agent"
    assert candidates[0].context == "root"


def test_root_service_with_non_writable_binary_is_not_flagged():
    analyzer = ServiceAnalyzer(CONFIG)
    services = [
        {
            "name": "ssh",
            "user": "root",
            "path": "/usr/sbin/sshd",
            "owner": "root",
            "group": "root",
            "mode": "0755",
        }
    ]

    candidates = analyzer.analyze_linux(services, "student", ["student"])

    assert candidates == []


def test_non_elevated_service_is_never_flagged_even_if_writable():
    analyzer = ServiceAnalyzer(CONFIG)
    services = [
        {
            "name": "user-app",
            "user": "student",
            "path": "/home/student/app.sh",
            "owner": "student",
            "group": "student",
            "mode": "0777",
        }
    ]

    candidates = analyzer.analyze_linux(services, "student", ["student"])

    assert candidates == []


def test_windows_service_with_modify_acl_is_flagged():
    analyzer = ServiceAnalyzer(CONFIG)
    services = [
        {
            "name": "CustomSvc",
            "user": "LocalSystem",
            "path": "C:\\App\\svc.exe",
            "owner": "Administrators",
            "acl": [{"identity": "Everyone", "rights": "Modify"}],
        }
    ]

    candidates = analyzer.analyze_windows(services, "ctfuser", ["Users"])

    assert len(candidates) == 1
    assert candidates[0].context == "LocalSystem"
