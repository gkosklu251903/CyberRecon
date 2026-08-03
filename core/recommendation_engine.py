from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Set

import yaml

from core.confidence_engine import ConfidenceEngine
from core.logger import warning
from core.recommendation_deduplicator import RecommendationDeduplicator, RecommendationRule
from core.recommendation_scorer import EFFORT_BONUS, IMPACT_SCORE, PRIORITY_SCORE, RecommendationScorer
from models.recommendation import Recommendation

RULES_DIR = Path(__file__).resolve().parents[1] / "recommendations"
CATEGORY_LABELS = {"web": "Web", "api": "API", "auth": "Authentication", "cms": "CMS", "headers": "Headers"}


class RecommendationEngine:
    """Turns a scan's derived `conditions` set - the same vocabulary core/rule_engine.py,
    core/mitre_engine.py, and core/owasp_engine.py already consume - into a ranked,
    deduplicated, evidence-backed recommendation list (Ders 25). Loads
    recommendations/*.yaml once at construction; MITRE/OWASP linkage is attached from the
    mappings RuleBasedDecisionEngine.evaluate() already computed, not recomputed here."""

    def __init__(self, rules_dir: Path | None = None) -> None:
        self.deduplicator = RecommendationDeduplicator()
        self.scorer = RecommendationScorer()
        self.rules = self.load_rules(rules_dir or RULES_DIR)

    def load_rules(self, rules_dir: Path) -> List[RecommendationRule]:
        rules: List[RecommendationRule] = []
        if not rules_dir.exists():
            return rules

        for path in sorted(rules_dir.glob("*.yaml")):
            category = CATEGORY_LABELS.get(path.stem, path.stem.capitalize())
            with path.open("r", encoding="utf-8") as handle:
                raw_rules = yaml.safe_load(handle) or []

            for raw_rule in raw_rules:
                rule_id = str(raw_rule.get("id", "")).strip()
                finding_type = str(raw_rule.get("finding_type", "")).strip()
                priority = str(raw_rule.get("priority", "")).strip().upper()
                impact = str(raw_rule.get("impact", "")).strip().upper()
                effort = str(raw_rule.get("effort", "")).strip().upper()

                if not rule_id or not finding_type:
                    warning(
                        f"RecommendationEngine: rule in {path.name} is missing id/finding_type -> skipping"
                    )
                    continue
                if priority not in PRIORITY_SCORE:
                    warning(
                        f"RecommendationEngine: rule {rule_id} has invalid priority {priority!r} -> skipping"
                    )
                    continue
                if impact not in IMPACT_SCORE:
                    warning(f"RecommendationEngine: rule {rule_id} has invalid impact {impact!r} -> skipping")
                    continue
                if effort not in EFFORT_BONUS:
                    warning(f"RecommendationEngine: rule {rule_id} has invalid effort {effort!r} -> skipping")
                    continue

                rules.append(
                    RecommendationRule(
                        id=rule_id,
                        finding_type=finding_type,
                        category=category,
                        priority=priority,
                        title=str(raw_rule.get("title", "")).strip(),
                        description=str(raw_rule.get("description", "")).strip(),
                        remediation=str(raw_rule.get("remediation", "")).strip(),
                        impact=impact,
                        effort=effort,
                    )
                )

        return rules

    def build(
        self,
        conditions: Set[str],
        mitre_mappings: List[Any],
        owasp_mappings: List[Any],
    ) -> List[Recommendation]:
        matched = [rule for rule in self.rules if rule.finding_type in conditions]
        groups = self.deduplicator.deduplicate(matched)

        mitre_by_type: Dict[str, List[Any]] = defaultdict(list)
        for mapping in mitre_mappings:
            mitre_by_type[mapping.finding_type].append(mapping)

        owasp_by_type: Dict[str, List[Any]] = defaultdict(list)
        for mapping in owasp_mappings:
            owasp_by_type[mapping.finding_type].append(mapping)

        recommendations: List[Recommendation] = []
        for group in groups:
            finding_ids = group["finding_ids"]
            owasp_ids = sorted({m.category_id for ft in finding_ids for m in owasp_by_type.get(ft, [])})
            mitre_ids = sorted({m.technique_id for ft in finding_ids for m in mitre_by_type.get(ft, [])})

            score = self.scorer.score(group["priority"], group["impact"], group["effort"])
            confidence = min(0.95, 0.6 + 0.1 * len(finding_ids))

            recommendations.append(
                Recommendation(
                    id=group["id"],
                    category=group["category"],
                    title=group["title"],
                    remediation=group["remediation"],
                    priority=group["priority"],
                    impact=group["impact"],
                    effort=group["effort"],
                    score=score,
                    confidence=confidence,
                    confidence_label=ConfidenceEngine.label_for_ratio(confidence),
                    finding_ids=finding_ids,
                    evidence=group["evidence"],
                    owasp=owasp_ids,
                    mitre=mitre_ids,
                )
            )

        recommendations.sort(key=lambda rec: rec.score, reverse=True)
        return recommendations

    def group_by_category(self, recommendations: List[Recommendation]) -> Dict[str, int]:
        groups: Dict[str, int] = {}
        for recommendation in recommendations:
            groups[recommendation.category] = groups.get(recommendation.category, 0) + 1
        return groups
