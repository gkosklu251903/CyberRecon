import sys
import textwrap
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.mitre_engine import MitreEngine
from core.mitre_mapper import MitreMapper

TECHNIQUES_YAML = textwrap.dedent(
    """
    - id: T1046
      name: Network Service Discovery
      tactic: Discovery
      description: Test technique.
      references: ["https://attack.mitre.org/techniques/T1046/"]
    - id: T1552
      name: Unsecured Credentials
      tactic: Credential Access
      description: Test technique.
      references: []
    """
)


def _make_mapper(tmp_path: Path) -> MitreMapper:
    techniques_path = tmp_path / "techniques.yaml"
    techniques_path.write_text(TECHNIQUES_YAML, encoding="utf-8")
    return MitreMapper(techniques_path=techniques_path)


def _make_engine(tmp_path: Path, rules_yaml: str) -> MitreEngine:
    rules_path = tmp_path / "mitre_rules.yaml"
    rules_path.write_text(textwrap.dedent(rules_yaml), encoding="utf-8")
    return MitreEngine(rules_path=rules_path, mapper=_make_mapper(tmp_path))


def test_valid_mapping_resolves_fully(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 0.80
        """,
    )

    mappings = engine.map_conditions({"exposed_service"})

    assert len(mappings) == 1
    mapping = mappings[0]
    assert mapping.technique_id == "T1046"
    assert mapping.technique == "Network Service Discovery"
    assert mapping.tactic == "Discovery"
    assert mapping.confidence == 0.80
    assert mapping.confidence_label == "High"


def test_no_match_produces_no_mapping(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 0.80
        """,
    )

    assert engine.map_conditions({"some_other_condition"}) == []


def test_unknown_technique_id_is_skipped_not_raised(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T9999
            confidence: 0.80
        """,
    )

    assert engine.map_conditions({"exposed_service"}) == []


def test_missing_rules_file_returns_empty(tmp_path):
    engine = MitreEngine(rules_path=tmp_path / "does_not_exist.yaml", mapper=_make_mapper(tmp_path))

    assert engine.rules == []
    assert engine.map_conditions({"exposed_service"}) == []


def test_invalid_confidence_is_skipped(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 1.5
        - id: MIT-002
          finding_type: git_exposure
          mitre:
            technique: T1552
            confidence: not-a-number
        """,
    )

    assert engine.rules == []
    assert engine.map_conditions({"exposed_service", "git_exposure"}) == []


def test_duplicate_mapping_collapses_to_one(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 0.80
        - id: MIT-002
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 0.90
        """,
    )

    mappings = engine.map_conditions({"exposed_service"})

    assert len(mappings) == 1
    assert mappings[0].confidence == 0.80


def test_finding_mapped_to_multiple_techniques(tmp_path):
    engine = _make_engine(
        tmp_path,
        """
        - id: MIT-001
          finding_type: exposed_service
          mitre:
            technique: T1046
            confidence: 0.80
        - id: MIT-002
          finding_type: exposed_service
          mitre:
            technique: T1552
            confidence: 0.60
        """,
    )

    mappings = engine.map_conditions({"exposed_service"})

    assert {mapping.technique_id for mapping in mappings} == {"T1046", "T1552"}


def test_confidence_label_buckets():
    assert MitreEngine.confidence_label(0.95) == "Very High"
    assert MitreEngine.confidence_label(0.80) == "High"
    assert MitreEngine.confidence_label(0.55) == "Medium"
    assert MitreEngine.confidence_label(0.20) == "Low"
