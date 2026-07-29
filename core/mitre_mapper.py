from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Optional

import yaml

from core.logger import warning
from models.mitre_technique import MitreTechnique

TECHNIQUES_PATH = Path(__file__).resolve().parents[1] / "data" / "mitre" / "techniques.yaml"
TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


class MitreMapper:
    """Resolves a MITRE ATT&CK technique id to its full Tactic/name/description, from the
    local database in data/mitre/techniques.yaml (no network calls per scan)."""

    def __init__(self, techniques_path: Path | None = None) -> None:
        self.techniques_path = techniques_path or TECHNIQUES_PATH
        self.techniques: Dict[str, MitreTechnique] = self.load(self.techniques_path)

    def load(self, path: Path) -> Dict[str, MitreTechnique]:
        techniques: Dict[str, MitreTechnique] = {}
        if not path.exists():
            return techniques

        with path.open("r", encoding="utf-8") as handle:
            raw_entries = yaml.safe_load(handle) or []

        for raw in raw_entries:
            technique_id = str(raw.get("id", "")).strip()
            if not TECHNIQUE_ID_PATTERN.match(technique_id):
                warning(f"MitreMapper: skipping malformed technique id {technique_id!r}")
                continue
            techniques[technique_id] = MitreTechnique(
                id=technique_id,
                name=str(raw.get("name", "")),
                tactic=str(raw.get("tactic", "")),
                description=str(raw.get("description", "")).strip(),
                references=list(raw.get("references", [])),
            )
        return techniques

    def get(self, technique_id: str) -> Optional[MitreTechnique]:
        return self.techniques.get(technique_id)
