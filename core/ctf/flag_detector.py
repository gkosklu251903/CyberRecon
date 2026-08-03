from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from core.ctf.evidence_manager import load_ctf_config
from models.secret import SOURCE_CONFIG, SOURCE_HEADER, SOURCE_HTML, SOURCE_JAVASCRIPT

DEFAULT_PATTERNS = [
    r"FLAG\{[^}]{1,200}\}",
    r"CTF\{[^}]{1,200}\}",
    r"HTB\{[^}]{1,200}\}",
    r"flag\{[^}]{1,200}\}",
]
DEFAULT_LOOSE_PATTERN = r"(?i)\bflag\b\s*[:=]\s*[\"']?([A-Za-z0-9_\-{}]{4,200})[\"']?"
DEFAULT_MAX_JS_FILES = 15


@dataclass
class RawFlagCandidate:
    """In-memory-only intermediate result (item 7's "never fully display a flag" rule
    extends to never logging one either) - `value` never leaves this object;
    core/ctf/flag_classifier.py masks it into a models.flag_evidence.FlagEvidence before
    anything else sees it."""

    value: str
    pattern_name: str
    source: str
    location: str


class FlagDetector:
    """Ders 41 item 5/6: classifies flag-*shaped* strings already present in evidence
    CyberRecon collected for other reasons (item 5's explicit rule - this never searches
    a filesystem or process list for a flag). Reuses the exact same HTML/JavaScript/
    header evidence shape core/secrets/secret_detector.py already scans, so the scan
    pipeline can collect it once and hand it to both engines."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self.config = config if config is not None else load_ctf_config()
        flags_config = self.config.get("flags", {})
        self.enabled: bool = flags_config.get("enabled", True)
        self.patterns = [re.compile(pattern) for pattern in flags_config.get("patterns", DEFAULT_PATTERNS)]
        self.loose_pattern = re.compile(flags_config.get("loose_pattern", DEFAULT_LOOSE_PATTERN))
        self.max_js_files: int = flags_config.get("detection", {}).get("max_js_files", DEFAULT_MAX_JS_FILES)

    def detect(self, evidence: Dict[str, Any]) -> List[RawFlagCandidate]:
        if not self.enabled:
            return []

        candidates: List[RawFlagCandidate] = []

        html = evidence.get("html") or ""
        if html:
            candidates.extend(self._scan(html, SOURCE_HTML, "HTML"))

        for url, text in list((evidence.get("javascript") or {}).items())[: self.max_js_files]:
            if text:
                candidates.extend(self._scan(text, SOURCE_JAVASCRIPT, url))

        for name, value in (evidence.get("headers") or {}).items():
            candidates.extend(self._scan(f"{name}: {value}", SOURCE_HEADER, f"header:{name}"))

        for path, text in (evidence.get("config_files") or {}).items():
            if text:
                candidates.extend(self._scan(text, SOURCE_CONFIG, path))

        return candidates

    def _scan(self, text: str, source: str, location_label: str) -> List[RawFlagCandidate]:
        candidates: List[RawFlagCandidate] = []
        claimed_spans: List[Tuple[int, int]] = []

        for pattern in self.patterns:
            for match in pattern.finditer(text):
                span = match.span()
                if self._overlaps(span, claimed_spans):
                    continue
                claimed_spans.append(span)
                candidates.append(
                    RawFlagCandidate(
                        value=match.group(0),
                        pattern_name="bracketed",
                        source=source,
                        location=f"{location_label}:{text.count(chr(10), 0, span[0]) + 1}",
                    )
                )

        for match in self.loose_pattern.finditer(text):
            span = match.span(1) if match.groups() else match.span()
            if self._overlaps(span, claimed_spans):
                continue
            claimed_spans.append(span)
            value = match.group(1) if match.groups() else match.group(0)
            candidates.append(
                RawFlagCandidate(
                    value=value,
                    pattern_name="loose",
                    source=source,
                    location=f"{location_label}:{text.count(chr(10), 0, span[0]) + 1}",
                )
            )

        return candidates

    def _overlaps(self, span: Tuple[int, int], claimed_spans: List[Tuple[int, int]]) -> bool:
        return any(span[0] < end and start < span[1] for start, end in claimed_spans)
