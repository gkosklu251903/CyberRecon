import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.owasp_engine import OwaspEngine
from core.owasp_mapper import OwaspMapper

TOP10_YAML = textwrap.dedent(
    """
    - id: A05
      name: Security Misconfiguration
      description: Test category.
      references: ["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"]
    - id: A02
      name: Cryptographic Failures
      description: Test category.
      references: []
    """
)


def _make_mapper(tmp_path: Path) -> OwaspMapper:
    top10_path = tmp_path / "top10.yaml"
    top10_path.write_text(TOP10_YAML, encoding="utf-8")
    return OwaspMapper(top10_path=top10_path)


def _make_engine(tmp_path: Path, rules_yaml: str) -> OwaspEngine:
    rules_path = tmp_path / "owasp_rules.yaml"
    rules_path.write_text(textwrap.dedent(rules_yaml), encoding="utf-8")
    return OwaspEngine(rules_path=rules_path, mapper=_make_mapper(tmp_path))


def test_valid_mapping_resolves_with_evidence_and_source(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
          evidence: "Missing security header: Content-Security-Policy"
          source: "HTTP response headers"
        """,
    )

    mappings = engine.map_conditions({"missing_csp"})

    assert len(mappings) == 1
    mapping = mappings[0]
    assert mapping.category_id == "A05"
    assert mapping.category_name == "Security Misconfiguration"
    assert mapping.confidence == 0.85
    assert mapping.confidence_label == "High"
    assert mapping.evidence == "Missing security header: Content-Security-Policy"
    assert mapping.source == "HTTP response headers"


def test_no_match_produces_no_mapping(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
        """,
    )

    assert engine.map_conditions({"some_other_condition"}) == []


def test_invalid_category_id_is_skipped_not_raised(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A99
            confidence: 0.85
        """,
    )

    assert engine.rules == []
    assert engine.map_conditions({"missing_csp"}) == []


def test_missing_rules_file_returns_empty(tmp_path):
    engine = OwaspEngine(rules_path=tmp_path / "does_not_exist.yaml", mapper=_make_mapper(tmp_path))

    assert engine.rules == []
    assert engine.map_conditions({"missing_csp"}) == []


def test_confidence_out_of_range_is_skipped(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 1.5
        - id: OWASP-002
          finding_type: git_exposure
          owasp:
            category: A02
            confidence: -0.1
        """,
    )

    assert engine.rules == []
    assert engine.map_conditions({"missing_csp", "git_exposure"}) == []


def test_duplicate_mapping_collapses_to_one(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
        - id: OWASP-002
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.60
        """,
    )

    mappings = engine.map_conditions({"missing_csp"})

    assert len(mappings) == 1
    assert mappings[0].confidence == 0.85


def test_finding_mapped_to_multiple_categories(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
        - id: OWASP-002
          finding_type: missing_csp
          owasp:
            category: A02
            confidence: 0.55
        """,
    )

    mappings = engine.map_conditions({"missing_csp"})

    assert {mapping.category_id for mapping in mappings} == {"A05", "A02"}


def test_missing_evidence_and_source_fall_back_to_default(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
        """,
    )

    mappings = engine.map_conditions({"missing_csp"})

    assert mappings[0].evidence == "Not documented"
    assert mappings[0].source == "Not documented"


def test_category_summary_and_coverage(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: OWASP-001
          finding_type: missing_csp
          owasp:
            category: A05
            confidence: 0.85
        - id: OWASP-002
          finding_type: missing_hsts
          owasp:
            category: A05
            confidence: 0.80
        """,
    )

    mappings = engine.map_conditions({"missing_csp", "missing_hsts"})
    summary = engine.category_summary(mappings)
    coverage = engine.coverage(mappings)

    assert summary == {"A05: Security Misconfiguration": 2}
    assert coverage == {"categories_found": 1, "total_categories": 10}


def test_confidence_label_buckets():
    assert OwaspEngine.confidence_label(0.95) == "Very High"
    assert OwaspEngine.confidence_label(0.80) == "High"
    assert OwaspEngine.confidence_label(0.55) == "Medium"
    assert OwaspEngine.confidence_label(0.20) == "Low"
