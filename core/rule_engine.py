from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Set

import yaml

RULES_DIR = Path(__file__).resolve().parents[1] / "rules"


def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


@dataclass
class Rule:
    id: str
    conditions: List[str]
    severity: str
    recommendation: str
    owasp: List[str] = field(default_factory=list)
    mitre: List[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "Rule":
        return cls(
            id=str(raw["id"]),
            conditions=_as_list(raw.get("conditions")),
            severity=str(raw.get("severity", "Medium")),
            recommendation=str(raw.get("recommendation", "")),
            owasp=_as_list(raw.get("owasp")),
            mitre=_as_list(raw.get("mitre")),
        )


class RuleEngine:
    """Loads YAML rule files and AND-matches their conditions against a scan's derived
    condition set - e.g. `IF cms_wordpress AND login_page_present THEN severity=High`."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.rules_dir = rules_dir or RULES_DIR
        self.rules: List[Rule] = self.load_rules(self.rules_dir)

    def load_rules(self, rules_dir: Path) -> List[Rule]:
        rules: List[Rule] = []
        if not rules_dir.exists():
            return rules
        for path in sorted(rules_dir.glob("*.yaml")):
            with path.open("r", encoding="utf-8") as handle:
                raw_rules = yaml.safe_load(handle) or []
            for raw_rule in raw_rules:
                rules.append(Rule.from_dict(raw_rule))
        return rules

    def evaluate(self, conditions: Set[str]) -> List[Rule]:
        return [rule for rule in self.rules if rule.conditions and set(rule.conditions) <= conditions]
