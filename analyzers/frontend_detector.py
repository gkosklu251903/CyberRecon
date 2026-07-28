from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

FRONTEND_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "React": {
        "patterns": [r"react-dom", r"data-reactroot", r"__react_devtools_global_hook__", r"\breact\b"],
        "version_pattern": r"react[@/]([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    },
    "Angular": {
        "patterns": [r"ng-version", r"ng-app", r"angular(\.min)?\.js", r"zone\.js"],
        "version_pattern": r'ng-version=["\']([0-9]+\.[0-9]+(?:\.[0-9]+)?)',
    },
    "Vue.js": {
        "patterns": [r"__vue__", r"data-v-[0-9a-f]{6,}", r"vue(\.min)?\.js"],
        "version_pattern": r"vue[@/]([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    },
    "Next.js": {
        "patterns": [r"__next_data__", r"/_next/static/"],
        "version_pattern": None,
    },
    "Nuxt.js": {
        "patterns": [r"__nuxt__", r"/_nuxt/"],
        "version_pattern": None,
    },
    "Svelte": {
        "patterns": [r"svelte-[0-9a-z]{5,}", r"\bsvelte\b"],
        "version_pattern": None,
    },
    "Bootstrap": {
        "patterns": [r"bootstrap(\.min)?\.(css|js)", r"bootstrap\.bundle"],
        "version_pattern": r"bootstrap[@/]([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
    },
}

# Common Tailwind utility-class tokens. A handful of distinct hits across class
# attributes is a decent passive signal even when no "tailwind" string appears anywhere
# (e.g. a purged/minified production build).
TAILWIND_UTILITY_PATTERN = re.compile(
    r"\b(?:flex|grid|px-\d|py-\d|mt-\d|mb-\d|bg-[a-z]+-\d{2,3}|text-[a-z]+-\d{2,3}|rounded-(?:sm|md|lg|xl|full))\b"
)
TAILWIND_UTILITY_THRESHOLD = 5


class FrontendDetector:
    """Infers frontend frameworks/libraries (React, Vue, Angular, ...) from HTML markers."""

    def analyze(self, html: str, soup) -> Dict[str, Any]:
        lowered_html = html.lower()
        detected: List[Dict[str, Any]] = []

        for name, signature in FRONTEND_SIGNATURES.items():
            if not any(re.search(pattern, lowered_html, re.IGNORECASE) for pattern in signature["patterns"]):
                continue
            version = None
            if signature["version_pattern"]:
                match = re.search(signature["version_pattern"], html, re.IGNORECASE)
                if match:
                    version = match.group(1)
            detected.append({"name": name, "version": version, "confidence": 75 if version else 60})

        tailwind = self._detect_tailwind(lowered_html, soup)
        if tailwind:
            detected.append(tailwind)

        return {
            "detected": detected,
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _detect_tailwind(self, lowered_html: str, soup) -> Optional[Dict[str, Any]]:
        if "tailwind" in lowered_html:
            return {"name": "Tailwind CSS", "version": None, "confidence": 80}

        class_values = (
            " ".join(" ".join(tag.get("class", [])) for tag in soup.find_all(class_=True)) if soup else ""
        )
        hits = len(set(TAILWIND_UTILITY_PATTERN.findall(class_values)))
        if hits >= TAILWIND_UTILITY_THRESHOLD:
            return {"name": "Tailwind CSS", "version": None, "confidence": 55}
        return None
