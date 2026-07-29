import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.passive_recon.scope_manager import ScopeConfig, ScopeManager


def test_exact_domain_match_is_in_scope():
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"]))
    assert manager.is_in_scope("example.com") is True
    assert manager.classify("example.com") == "IN_SCOPE"


def test_subdomain_is_in_scope_when_allowed():
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"], allow_subdomains=True))
    assert manager.is_in_scope("api.example.com") is True
    assert manager.is_in_scope("dev.api.example.com") is True


def test_subdomain_is_out_of_scope_when_subdomains_disallowed():
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"], allow_subdomains=False))
    assert manager.is_in_scope("api.example.com") is False
    assert manager.is_in_scope("example.com") is True


def test_unrelated_domain_is_out_of_scope():
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"]))
    assert manager.is_in_scope("example-other.com") is False
    assert manager.classify("external-company.com") == "OUT_OF_SCOPE"


def test_lookalike_suffix_is_not_treated_as_subdomain():
    """notexample.com must not be considered a subdomain of example.com just because the
    string ends with the same characters."""
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com"]))
    assert manager.is_in_scope("notexample.com") is False


def test_case_and_trailing_dot_are_normalized():
    manager = ScopeManager(ScopeConfig(allowed_domains=["Example.com"]))
    assert manager.is_in_scope("API.EXAMPLE.COM.") is True


def test_no_allowed_domains_fails_closed():
    manager = ScopeManager(ScopeConfig(allowed_domains=[]))
    assert manager.is_in_scope("example.com") is False


def test_multiple_allowed_domains():
    manager = ScopeManager(ScopeConfig(allowed_domains=["example.com", "example.org"]))
    assert manager.is_in_scope("api.example.org") is True
    assert manager.is_in_scope("example.net") is False
