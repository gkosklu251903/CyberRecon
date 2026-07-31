import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.privilege.scheduled_task_analyzer import ScheduledTaskAnalyzer

CONFIG = {"elevated_contexts": {"linux": ["root"], "windows": ["SYSTEM"]}}


def test_root_cron_job_with_writable_script_is_flagged():
    """Item 13's worked example: a root cron job referencing a script the current user
    can write to."""
    analyzer = ScheduledTaskAnalyzer(CONFIG)
    entries = [
        {
            "schedule": "*/5 * * * *",
            "user": "root",
            "command": "/opt/scripts/backup.sh",
            "path": "/opt/scripts/backup.sh",
            "owner": "root",
            "group": "student",
            "mode": "0664",
        }
    ]

    candidates = analyzer.analyze_cron(entries, "student", ["student"])

    assert len(candidates) == 1
    assert candidates[0].context == "root"


def test_user_cron_job_is_never_flagged():
    analyzer = ScheduledTaskAnalyzer(CONFIG)
    entries = [
        {
            "schedule": "0 * * * *",
            "user": "student",
            "command": "/home/student/job.sh",
            "path": "/home/student/job.sh",
            "owner": "student",
            "group": "student",
            "mode": "0777",
        }
    ]

    candidates = analyzer.analyze_cron(entries, "student", ["student"])

    assert candidates == []


def test_root_cron_job_with_read_only_script_is_not_flagged():
    analyzer = ScheduledTaskAnalyzer(CONFIG)
    entries = [
        {
            "schedule": "0 0 * * *",
            "user": "root",
            "command": "/opt/scripts/protected.sh",
            "path": "/opt/scripts/protected.sh",
            "owner": "root",
            "group": "root",
            "mode": "0700",
        }
    ]

    candidates = analyzer.analyze_cron(entries, "student", ["student"])

    assert candidates == []


def test_windows_scheduled_task_running_as_system_with_writable_action_is_flagged():
    analyzer = ScheduledTaskAnalyzer(CONFIG)
    tasks = [
        {
            "name": "NightlyBackup",
            "run_as": "SYSTEM",
            "action": "C:\\Scripts\\backup.bat",
            "acl": [{"identity": "Users", "rights": "Write"}],
        }
    ]

    candidates = analyzer.analyze_scheduled_tasks(tasks, "ctfuser", ["Users"])

    assert len(candidates) == 1
    assert candidates[0].task_name == "NightlyBackup"
