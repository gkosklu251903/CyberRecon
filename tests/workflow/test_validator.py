import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.workflow.workflow_validator import SEVERITY_ERROR, SEVERITY_WARNING, WorkflowValidator


def test_missing_dependency_is_reported_as_an_error(tmp_path):
    validator = WorkflowValidator({"validation": {"dependencies": ["this_module_does_not_exist_xyz"]}})
    issues = validator.validate(tmp_path)
    dependency_issues = [issue for issue in issues if issue.check == "dependencies"]
    assert len(dependency_issues) == 1
    assert dependency_issues[0].severity == SEVERITY_ERROR
    assert WorkflowValidator.has_errors(issues)


def test_missing_config_file_is_only_a_warning(tmp_path):
    validator = WorkflowValidator({"validation": {"config_files": ["config/this_file_does_not_exist.yaml"]}})
    issues = validator.validate(tmp_path)
    config_issues = [issue for issue in issues if issue.check == "config_files"]
    assert len(config_issues) == 1
    assert config_issues[0].severity == SEVERITY_WARNING
    assert not WorkflowValidator.has_errors(issues)


def test_python_version_below_minimum_is_an_error(tmp_path):
    validator = WorkflowValidator({"validation": {"min_python": [99, 0]}})
    issues = validator.validate(tmp_path)
    version_issues = [issue for issue in issues if issue.check == "python_version"]
    assert len(version_issues) == 1
    assert version_issues[0].severity == SEVERITY_ERROR


def test_writable_output_directory_produces_no_issue(tmp_path):
    validator = WorkflowValidator({"validation": {"dependencies": [], "config_files": []}})
    issues = validator.validate(tmp_path / "reports")
    assert not any(issue.check == "output_directory" for issue in issues)
    assert (tmp_path / "reports").exists()


def test_clean_config_produces_no_errors(tmp_path):
    validator = WorkflowValidator({"validation": {"dependencies": ["yaml"], "config_files": []}})
    issues = validator.validate(tmp_path)
    assert not WorkflowValidator.has_errors(issues)
