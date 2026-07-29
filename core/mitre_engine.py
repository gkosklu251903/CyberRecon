from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set

import yaml

from core.logger import warning
from core.mitre_mapper import MitreMapper
from models.mitre_mapping import MitreMapping

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "mitre_rules.yaml"


@dataclass
class MitreRule:
    id: str
    finding_type: str
    technique_id: str
    confidence: float


class MitreEngine:
    """Maps a scan's derived `conditions` set (the same vocabulary core/rule_engine.py and
    core/correlation_engine.py already consume) to MITRE ATT&CK techniques, via
    rules/mitre_rules.yaml + core/mitre_mapper.py. A finding_type with no matching rule
    simply produces no mapping - findings are never forced onto a technique they don't
    really match (Ders 23 item 3)."""

    def __init__(self, rules_path: Path | None = None, mapper: Optional[MitreMapper] = None) -> None:
        self.mapper = mapper or MitreMapper()
        self.rules = self.load_rules(rules_path or RULES_PATH)

    def load_rules(self, path: Path) -> List[MitreRule]:
        rules: List[MitreRule] = []
        if not path.exists():
            return rules

        with path.open("r", encoding="utf-8") as handle:
            raw_rules = yaml.safe_load(handle) or []

        for raw_rule in raw_rules:
            rule_id = str(raw_rule.get("id", "")).strip() or "unknown"
            finding_type = str(raw_rule.get("finding_type", "")).strip()
            mitre_block = raw_rule.get("mitre") or {}
            technique_id = str(mitre_block.get("technique", "")).strip()

            if not finding_type or not technique_id:
                warning(f"MitreEngine: rule {rule_id} is missing finding_type/technique -> skipping")
                continue

            try:
                confidence = float(mitre_block.get("confidence"))
            except (TypeError, ValueError):
                warning(f"MitreEngine: rule {rule_id} has a non-numeric confidence -> skipping")
                continue

            if not (0.0 <= confidence <= 1.0):
                warning(f"MitreEngine: rule {rule_id} has out-of-range confidence {confidence} -> skipping")
                continue

            rules.append(
                MitreRule(id=rule_id, finding_type=finding_type, technique_id=technique_id, confidence=confidence)
            )

        return rules

    def map_conditions(self, conditions: Set[str]) -> List[MitreMapping]:
        mappings: List[MitreMapping] = []
        seen_pairs: Set[tuple] = set()

        for rule in self.rules:
            if rule.finding_type not in conditions:
                continue

            pair = (rule.finding_type, rule.technique_id)
            if pair in seen_pairs:
                warning(f"MitreEngine: duplicate mapping {pair} (rule {rule.id}) -> skipping")
                continue

            technique = self.mapper.get(rule.technique_id)
            if technique is None:
                warning(f"MitreEngine: rule {rule.id} references unknown technique {rule.technique_id!r} -> skipping")
                continue

            seen_pairs.add(pair)
            mappings.append(
                MitreMapping(
                    finding_type=rule.finding_type,
                    tactic=technique.tactic,
                    technique_id=technique.id,
                    technique=technique.name,
                    confidence=rule.confidence,
                    confidence_label=self.confidence_label(rule.confidence),
                )
            )

        return mappings

    @staticmethod
    def confidence_label(score: float) -> str:
        if score >= 0.90:
            return "Very High"
        if score >= 0.75:
            return "High"
        if score >= 0.50:
            return "Medium"
        return "Low"

    def tactic_summary(self, mappings: List[MitreMapping]) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for mapping in mappings:
            summary[mapping.tactic] = summary.get(mapping.tactic, 0) + 1
        return summary
