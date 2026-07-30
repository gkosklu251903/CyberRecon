from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Optional

import yaml

from models.secret import PRIVATE_KEY, SSH_KEY

SECRETS_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "secrets.yaml"

DEFAULT_VISIBLE_PREFIX = 4
DEFAULT_VISIBLE_SUFFIX = 4
DEFAULT_FULL_REDACT_TYPES = [PRIVATE_KEY, SSH_KEY]

REDACTED = "********"


def load_secrets_config(path: Optional[Path] = None) -> Dict[str, Any]:
    """Loads config/secrets.yaml. Every caller reads through `.get(..., default)`, so a
    missing key (or the whole file missing) degrades to sane defaults - same resilience
    philosophy as core/vulnerability/severity_analyzer.load_vulnerability_config."""
    resolved_path = path or SECRETS_CONFIG_PATH
    if not resolved_path.exists():
        return {}
    with resolved_path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle) or {}


class SecretMasker:
    """Ders 40 item 1/13's Secret Masking - the report (and every log line, item 14) only
    ever sees this output, never the raw value. `visible_prefix`/`visible_suffix` are
    config-driven (item 29); types in `full_redact_types` never show any part of the
    value at all, regardless of length."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_secrets_config()
        masking_config = self.config.get("masking", {})
        self.enabled: bool = masking_config.get("enabled", True)
        self.visible_prefix: int = masking_config.get("visible_prefix", DEFAULT_VISIBLE_PREFIX)
        self.visible_suffix: int = masking_config.get("visible_suffix", DEFAULT_VISIBLE_SUFFIX)
        self.full_redact_types = set(masking_config.get("full_redact_types", DEFAULT_FULL_REDACT_TYPES))

    def mask(self, raw_value: str, secret_type: str) -> str:
        if not self.enabled:
            return REDACTED

        if secret_type == PRIVATE_KEY:
            return self._mask_private_key(raw_value)
        if secret_type in self.full_redact_types:
            return REDACTED

        visible_span = self.visible_prefix + self.visible_suffix
        if len(raw_value) <= visible_span:
            return REDACTED

        return f"{raw_value[: self.visible_prefix]}...{raw_value[-self.visible_suffix :]}"

    def _mask_private_key(self, raw_value: str) -> str:
        """Item 22's PEM-aware masking - the BEGIN/END markers are kept (they're not
        secret, and confirm *what* was found) but the key body is fully redacted."""
        lines = raw_value.splitlines()
        if len(lines) < 2:
            return REDACTED
        return "\n".join([lines[0], REDACTED, lines[-1]])
