import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.recommendation_engine import RecommendationEngine
from models.mitre_mapping import MitreMapping
from models.owasp_mapping import OwaspMapping


def _make_engine(tmp_path: Path, filename: str, rules_yaml: str) -> RecommendationEngine:
    rules_dir = tmp_path / "recommendations"
    rules_dir.mkdir(exist_ok=True)
    (rules_dir / filename).write_text(textwrap.dedent(rules_yaml), encoding="utf-8")
    return RecommendationEngine(rules_dir=rules_dir)


def test_single_match_resolves_fully(tmp_path):
    engine = _make_engine(
        tmp_path,
        "headers.yaml",
        """
        - id: REC-HEAD-001
          finding_type: missing_csp
          priority: MEDIUM
          title: Review Content Security Policy
          description: CSP header missing.
          remediation: Configure a Content-Security-Policy header.
          impact: MEDIUM
          effort: LOW
        """,
    )

    recommendations = engine.build({"missing_csp"}, [], [])

    assert len(recommendations) == 1
    rec = recommendations[0]
    assert rec.id == "REC-HEAD-001"
    assert rec.category == "Headers"
    assert rec.finding_ids == ["missing_csp"]
    assert rec.evidence == ["CSP header missing."]
    assert rec.priority == "MEDIUM"


def test_no_match_produces_no_recommendation(tmp_path):
    engine = _make_engine(
        tmp_path,
        "headers.yaml",
        """
        - id: REC-HEAD-001
          finding_type: missing_csp
          priority: MEDIUM
          title: Review Content Security Policy
          remediation: Configure a Content-Security-Policy header.
          impact: MEDIUM
          effort: LOW
        """,
    )

    assert engine.build({"some_other_condition"}, [], []) == []


def test_shared_id_deduplicates_into_one_recommendation(tmp_path):
    engine = _make_engine(
        tmp_path,
        "auth.yaml",
        """
        - id: REC-AUTH-001
          finding_type: login_page_present
          priority: HIGH
          title: Review authentication configuration
          description: Login endpoint detected.
          remediation: Review authentication and session configuration.
          impact: HIGH
          effort: MEDIUM
        - id: REC-AUTH-001
          finding_type: mfa_not_detected
          priority: HIGH
          title: Review authentication configuration
          description: No MFA detected.
          remediation: Review authentication and session configuration.
          impact: HIGH
          effort: MEDIUM
        - id: REC-AUTH-001
          finding_type: session_cookie_missing_httponly
          priority: HIGH
          title: Review authentication configuration
          description: Session cookie missing HttpOnly.
          remediation: Review authentication and session configuration.
          impact: HIGH
          effort: MEDIUM
        """,
    )

    recommendations = engine.build(
        {"login_page_present", "mfa_not_detected", "session_cookie_missing_httponly"}, [], []
    )

    assert len(recommendations) == 1
    rec = recommendations[0]
    assert set(rec.finding_ids) == {
        "login_page_present",
        "mfa_not_detected",
        "session_cookie_missing_httponly",
    }
    assert len(rec.evidence) == 3


def test_invalid_priority_impact_effort_are_skipped(tmp_path):
    engine = _make_engine(
        tmp_path,
        "headers.yaml",
        """
        - id: REC-HEAD-001
          finding_type: missing_csp
          priority: SUPER-HIGH
          title: Review CSP
          remediation: Configure CSP.
          impact: MEDIUM
          effort: LOW
        - id: REC-HEAD-002
          finding_type: missing_hsts
          priority: MEDIUM
          title: Review HSTS
          remediation: Configure HSTS.
          impact: nonsense
          effort: LOW
        - id: REC-HEAD-003
          finding_type: missing_x_frame_options
          priority: MEDIUM
          title: Review X-Frame-Options
          remediation: Configure X-Frame-Options.
          impact: MEDIUM
          effort: nonsense
        """,
    )

    assert engine.rules == []
    assert engine.build({"missing_csp", "missing_hsts", "missing_x_frame_options"}, [], []) == []


def test_missing_rules_dir_returns_empty(tmp_path):
    engine = RecommendationEngine(rules_dir=tmp_path / "does_not_exist")

    assert engine.rules == []
    assert engine.build({"missing_csp"}, [], []) == []


def test_mitre_and_owasp_mappings_are_attached(tmp_path):
    engine = _make_engine(
        tmp_path,
        "auth.yaml",
        """
        - id: REC-AUTH-002
          finding_type: jwt_alg_none
          priority: CRITICAL
          title: Reject insecure JWT algorithm
          description: JWT alg none accepted.
          remediation: Reject JWTs signed with algorithm none.
          impact: HIGH
          effort: LOW
        """,
    )

    mitre_mappings = [
        MitreMapping(
            finding_type="jwt_alg_none",
            tactic="Credential Access",
            technique_id="T1606",
            technique="Forge Web Credentials",
            confidence=0.9,
            confidence_label="Very High",
        )
    ]
    owasp_mappings = [
        OwaspMapping(
            finding_type="jwt_alg_none",
            category_id="A07",
            category_name="Identification and Authentication Failures",
            confidence=0.9,
            confidence_label="Very High",
            evidence="JWT accepted with algorithm none.",
            source="Authentication & session analysis (JWT)",
        )
    ]

    recommendations = engine.build({"jwt_alg_none"}, mitre_mappings, owasp_mappings)

    assert len(recommendations) == 1
    rec = recommendations[0]
    assert rec.mitre == ["T1606"]
    assert rec.owasp == ["A07"]


def test_recommendations_sorted_by_score_descending(tmp_path):
    engine = _make_engine(
        tmp_path,
        "web.yaml",
        """
        - id: REC-WEB-001
          finding_type: directory_listing
          priority: LOW
          title: Disable directory listing
          remediation: Disable directory listing.
          impact: LOW
          effort: LOW
        - id: REC-WEB-002
          finding_type: git_exposure
          priority: CRITICAL
          title: Remove exposed .git directory
          remediation: Remove the exposed .git directory.
          impact: HIGH
          effort: LOW
        """,
    )

    recommendations = engine.build({"directory_listing", "git_exposure"}, [], [])

    assert [rec.id for rec in recommendations] == ["REC-WEB-002", "REC-WEB-001"]
    assert recommendations[0].score >= recommendations[1].score
