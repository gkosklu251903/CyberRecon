"""Ders 47 item 19 - loads config/api.yaml.

Same resilience convention every prior ders' loader already uses: a missing file/key
degrades to `{}` / `.get(..., default)` rather than raising, so the API still starts
(with sane defaults) even if config/api.yaml is deleted or incomplete.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

import yaml

API_CONFIG_PATH = Path(__file__).resolve().parents[1] / "config" / "api.yaml"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000
DEFAULT_JWT_ALGORITHM = "HS256"
DEFAULT_ACCESS_TOKEN_EXPIRE_MINUTES = 60
DEFAULT_SECRET_KEY = "changeme-dev-secret-do-not-use-in-production"

# The env var a real deployment overrides config/api.yaml's committed dev default
# secret_key with (item 19's YAML holds the *default*, not the only source).
JWT_SECRET_ENV_VAR = "CYBERRECON_JWT_SECRET"


def load_api_config(path: Optional[Path] = None) -> Dict[str, Any]:
    resolved_path = path or API_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


def jwt_secret_key(config: Dict[str, Any]) -> str:
    env_value = os.environ.get(JWT_SECRET_ENV_VAR)
    if env_value:
        return env_value
    return config.get("security", {}).get("jwt", {}).get("secret_key", DEFAULT_SECRET_KEY)
