from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Set

import yaml

from core.logger import warning
from core.owasp_mapper import OwaspMapper
from models.owasp_category import OWASP_TOP10_IDS
from models.owasp_mapping import OwaspMapping

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "owasp_rules.yaml"
DEFAULT_EVIDENCE = "Not documented"
DEFAULT_SOURCE = "Not documented"


@dataclass
class OwaspRule:
    id: str
    finding_type: str
    category_id: str
    confidence: float
    evidence: str
    source: str


class OwaspEngine:
    """Maps a scan's derived `conditions` set (the same vocabulary core/rule_engine.py,
    core/correlation_engine.py, and core/mitre_engine.py already consume) to OWASP Top 10
    categories, via rules/owasp_rules.yaml + core/owasp_mapper.py. A finding_type with no
    matching rule produces no mapping - findings are never forced onto a category they
    don't really match (Ders 24 item 3)."""

    def __init__(self, rules_path: Path | None = None, mapper: Optional[OwaspMapper] = None) -> None:
        self.mapper = mapper or OwaspMapper()
        self.rules = self.load_rules(rules_path or RULES_PATH)

    def load_rules(self, path: Path) -> List[OwaspRule]:
        rules: List[OwaspRule] = []
        if not path.exists():
            return rules

        with path.open("r", encoding="utf-8") as handle:
            raw_rules = yaml.safe_load(handle) or []

        for raw_rule in raw_rules:
            rule_id = str(raw_rule.get("id", "")).strip() or "unknown"
            finding_type = str(raw_rule.get("finding_type", "")).strip()
            owasp_block = raw_rule.get("owasp") or {}
            category_id = str(owasp_block.get("category", "")).strip()

            if not finding_type or category_id not in OWASP_TOP10_IDS:
                warning(f"OwaspEngine: rule {rule_id} has an invalid finding_type/category -> skipping")
                continue

            try:
                confidence = float(owasp_block.get("confidence"))
            except (TypeError, ValueError):
                warning(f"OwaspEngine: rule {rule_id} has a non-numeric confidence -> skipping")
                continue

            if not (0.0 <= confidence <= 1.0):
                warning(f"OwaspEngine: rule {rule_id} has out-of-range confidence {confidence} -> skipping")
                continue

            evidence = str(raw_rule.get("evidence") or DEFAULT_EVIDENCE).strip() or DEFAULT_EVIDENCE
            source = str(raw_rule.get("source") or DEFAULT_SOURCE).strip() or DEFAULT_SOURCE

            rules.append(
                OwaspRule(
                    id=rule_id,
                    finding_type=finding_type,
                    category_id=category_id,
                    confidence=confidence,
                    evidence=evidence,
                    source=source,
                )
            )

        return rules

    def map_conditions(self, conditions: Set[str]) -> List[OwaspMapping]:
        mappings: List[OwaspMapping] = []
        seen_pairs: Set[tuple] = set()

        for rule in self.rules:
            if rule.finding_type not in conditions:
                continue

            pair = (rule.finding_type, rule.category_id)
            if pair in seen_pairs:
                warning(f"OwaspEngine: duplicate mapping {pair} (rule {rule.id}) -> skipping")
                continue

            category = self.mapper.get(rule.category_id)
            if category is None:
                warning(f"OwaspEngine: rule {rule.id} references unknown category {rule.category_id!r} -> skipping")
                continue

            seen_pairs.add(pair)
            mappings.append(
                OwaspMapping(
                    finding_type=rule.finding_type,
                    category_id=category.id,
                    category_name=category.name,
                    confidence=rule.confidence,
                    confidence_label=self.confidence_label(rule.confidence),
                    evidence=rule.evidence,
                    source=rule.source,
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

    def category_summary(self, mappings: List[OwaspMapping]) -> Dict[str, int]:
        summary: Dict[str, int] = {}
        for mapping in mappings:
            key = f"{mapping.category_id}: {mapping.category_name}"
            summary[key] = summary.get(key, 0) + 1
        return summary

    def coverage(self, mappings: List[OwaspMapping]) -> Dict[str, int]:
        categories_found = {mapping.category_id for mapping in mappings}
        return {"categories_found": len(categories_found), "total_categories": len(OWASP_TOP10_IDS)}
