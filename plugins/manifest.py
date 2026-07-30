from __future__ import annotations

import inspect
from pathlib import Path
from typing import Any, Dict, Optional, Type

import yaml

from plugins.base import Plugin

MANIFEST_FILENAME = "manifest.yaml"


def load_manifest_for(plugin_cls: Type[Plugin]) -> Optional[Dict[str, Any]]:
    """Ders 36 item 20 - a plugin's declarative manifest.yaml, if its source file has one
    sitting next to it (e.g. plugins/custom/manifest.yaml alongside example_plugin.py).
    Purely optional and non-authoritative: the plugin class's own attributes remain the
    source of truth, this is only cross-checked against them during validation (see
    plugins/manager.py._validation_errors) to catch a manifest that's drifted out of
    sync with the code."""
    try:
        source_path = Path(inspect.getfile(plugin_cls)).resolve()
    except (TypeError, OSError):
        return None

    manifest_path = source_path.parent / MANIFEST_FILENAME
    if not manifest_path.exists():
        return None

    with manifest_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or None
