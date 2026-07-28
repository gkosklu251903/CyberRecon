from __future__ import annotations

import re
from typing import Any, Dict, Optional

# Purely passive/observational (item 6) - no risk scoring. Combines two weak signal
# sources: policy hint text near the form, and the password <input>'s own
# minlength/pattern attributes (when the site encodes its rules there).
TEXT_SIGNATURES = {
    "uppercase_required": [r"uppercase letter", r"capital letter"],
    "special_character_required": [r"special character", r"special symbol", r"special char"],
    "number_required": [r"contains? (?:a |one )?number", r"at least one number", r"one digit"],
}
MIN_LENGTH_PATTERN = re.compile(r"(?:minimum|at least|min\.?)\s+(\d{1,2})\s*characters?", re.IGNORECASE)


class PasswordPolicyDetector:
    """Best-effort, passive read of any observable password policy: minimum length,
    uppercase/number/special-character requirements."""

    def analyze(self, soup, html: str) -> Dict[str, Any]:
        lowered_html = html.lower()

        minimum_length = self._minlength_from_inputs(soup) or self._minlength_from_text(lowered_html)
        uppercase_required = self._matches_any(lowered_html, TEXT_SIGNATURES["uppercase_required"])
        special_character_required = self._matches_any(
            lowered_html, TEXT_SIGNATURES["special_character_required"]
        )
        number_required = self._matches_any(lowered_html, TEXT_SIGNATURES["number_required"])

        for pattern_attr in self._password_patterns(soup):
            if re.search(r"[A-Z]", pattern_attr):
                uppercase_required = True
            if re.search(r"0-9|\\d", pattern_attr):
                number_required = True
            if re.search(r"[!@#$%^&*]", pattern_attr):
                special_character_required = True

        policy_observed = any(
            [minimum_length, uppercase_required, special_character_required, number_required]
        )

        return {
            "policy_observed": policy_observed,
            "minimum_length": minimum_length,
            "uppercase_required": uppercase_required,
            "special_character_required": special_character_required,
            "number_required": number_required,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _password_patterns(self, soup) -> list:
        patterns = []
        for inp in soup.find_all("input", attrs={"type": "password"}):
            pattern = inp.get("pattern")
            if pattern:
                patterns.append(pattern)
        return patterns

    def _minlength_from_inputs(self, soup) -> Optional[int]:
        for inp in soup.find_all("input", attrs={"type": "password"}):
            minlength = inp.get("minlength")
            if minlength and str(minlength).isdigit():
                return int(minlength)
        return None

    def _minlength_from_text(self, lowered_html: str) -> Optional[int]:
        match = MIN_LENGTH_PATTERN.search(lowered_html)
        return int(match.group(1)) if match else None

    def _matches_any(self, text: str, patterns) -> bool:
        return any(re.search(pattern, text, re.IGNORECASE) for pattern in patterns)
