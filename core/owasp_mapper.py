from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional

import yaml

from core.logger import warning
from models.owasp_category import OWASP_TOP10_IDS, OwaspCategory

TOP10_PATH = Path(__file__).resolve().parents[1] / "data" / "owasp" / "top10.yaml"


class OwaspMapper:
    """Resolves an OWASP Top 10 category id to its full name/description, from the local
    database in data/owasp/top10.yaml."""

    def __init__(self, top10_path: Path | None = None) -> None:
        self.top10_path = top10_path or TOP10_PATH
        self.categories: Dict[str, OwaspCategory] = self.load(self.top10_path)

    def load(self, path: Path) -> Dict[str, OwaspCategory]:
        categories: Dict[str, OwaspCategory] = {}
        if not path.exists():
            return categories

        with path.open("r", encoding="utf-8") as handle:
            raw_entries = yaml.safe_load(handle) or []

        for raw in raw_entries:
            category_id = str(raw.get("id", "")).strip()
            if category_id not in OWASP_TOP10_IDS:
                warning(f"OwaspMapper: skipping unknown category id {category_id!r}")
                continue
            categories[category_id] = OwaspCategory(
                id=category_id,
                name=str(raw.get("name", "")),
                description=str(raw.get("description", "")).strip(),
                references=list(raw.get("references", [])),
            )
        return categories

    def get(self, category_id: str) -> Optional[OwaspCategory]:
        return self.categories.get(category_id)
