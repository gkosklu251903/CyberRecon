from __future__ import annotations

import concurrent.futures
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from risk.scoring import Scoring

# Passive signals: HTML/body substrings, meta[name=generator] pattern, response-header hints,
# and cookie-name hints. Any single match is enough to shortlist a CMS as a "candidate".
CMS_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "WordPress": {
        "html_patterns": [r"wp-content", r"wp-includes", r"wp-json"],
        "generator_pattern": r"wordpress\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": [],
        "cookie_hints": ["wordpress_", "wp-settings", "wordpress_logged_in"],
    },
    "Joomla": {
        "html_patterns": [r"/media/jui/", r"joomla!", r"com_content"],
        "generator_pattern": r"joomla!?\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": [],
        "cookie_hints": ["joomla_user_state"],
    },
    "Drupal": {
        "html_patterns": [r"drupal\.settings", r"sites/default/files", r"/sites/all/"],
        "generator_pattern": r"drupal\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": ["x-generator", "x-drupal-cache", "x-drupal-dynamic-cache"],
        "cookie_hints": ["ssess"],
    },
    "Ghost": {
        "html_patterns": [r"/ghost/api/", r"content=\"ghost"],
        "generator_pattern": r"ghost\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": [],
        "cookie_hints": ["ghost-"],
    },
    "Magento": {
        "html_patterns": [r"mage/cookies", r"magento", r"Mage\.Cookies"],
        "generator_pattern": r"magento\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": ["x-magento-cache-debug", "x-magento-tags"],
        "cookie_hints": ["frontend", "mage-cache-sessid"],
    },
    "PrestaShop": {
        "html_patterns": [r"prestashop"],
        "generator_pattern": r"prestashop\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": [],
        "cookie_hints": [],
    },
    "OpenCart": {
        "html_patterns": [r"opencart", r"catalog/view/theme"],
        "generator_pattern": r"opencart\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": [],
        "cookie_hints": [],
    },
    "TYPO3": {
        "html_patterns": [r"typo3conf", r"typo3temp", r"typo3\b"],
        "generator_pattern": r"typo3\s*([0-9]+(?:\.[0-9]+){0,2})?",
        "header_hints": ["x-typo3-parsetime"],
        "cookie_hints": ["fe_typo_user"],
    },
}

# Small, curated set of static/dir-structure probes per CMS. Only ever GET requests
# against well-known, non-destructive read-only paths - never brute forced.
STATIC_PROBES: Dict[str, List[str]] = {
    "WordPress": ["/wp-login.php", "/wp-json/", "/readme.html"],
    "Joomla": ["/administrator/", "/language/en-GB/en-GB.xml"],
    "Drupal": ["/CHANGELOG.txt", "/core/CHANGELOG.txt"],
    "Ghost": ["/ghost/"],
    "Magento": ["/static/version"],
    "PrestaShop": ["/admin"],
    "OpenCart": ["/index.php?route=common/home"],
    "TYPO3": ["/typo3/", "/typo3conf/"],
}

# Best-effort "latest known" major.minor per CMS, used only to flag "outdated" vs.
# "current". This is a coarse, manually maintained heuristic, not a CVE database, and
# will drift out of date over time.
LATEST_VERSIONS: Dict[str, tuple] = {
    "WordPress": (6, 5),
    "Joomla": (5, 0),
    "Drupal": (10, 2),
    "Ghost": (5, 0),
    "Magento": (2, 4),
    "PrestaShop": (8, 1),
    "OpenCart": (4, 0),
    "TYPO3": (12, 4),
}

# CMS major versions considered end-of-life / unsupported for a meaningful amount of time.
EOL_MAJOR_VERSIONS: Dict[str, int] = {
    "WordPress": 4,
    "Joomla": 3,
    "Drupal": 8,
    "Magento": 1,
    "TYPO3": 9,
}


class CMSDetector:
    """Detects WordPress/Joomla/Drupal/Ghost/Magento/PrestaShop/OpenCart/TYPO3.

    Combines passive signals (meta generator, HTML body, response headers, cookie names)
    already available from the main page response with a small set of read-only static
    file / directory probes used to confirm a match and, where possible, extract a version.
    """

    def __init__(self, client, threads: int = 10) -> None:
        self.client = client
        self.threads = max(1, threads)

    def analyze(
        self,
        base_url: str,
        headers: Dict[str, str],
        html: str,
        soup,
        cookie_names: List[str],
    ) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        lowered_html = html.lower()
        lowered_cookies = [name.lower() for name in cookie_names]
        generator_content = self._meta_generator(soup)

        candidates: Dict[str, Dict[str, Any]] = {}
        for name, signature in CMS_SIGNATURES.items():
            evidence: List[str] = []
            version: Optional[str] = None

            if generator_content:
                match = re.search(signature["generator_pattern"], generator_content, re.IGNORECASE)
                if match:
                    evidence.append("meta:generator")
                    version = version or self._group_or_none(match)

            for pattern in signature["html_patterns"]:
                if re.search(pattern, lowered_html, re.IGNORECASE):
                    evidence.append("html")
                    break

            for header_name in signature["header_hints"]:
                if header_name in normalized_headers:
                    evidence.append(f"header:{header_name}")

            for cookie_hint in signature["cookie_hints"]:
                if any(cookie_hint in cookie for cookie in lowered_cookies):
                    evidence.append("cookie")
                    break

            if evidence:
                candidates[name] = {"evidence": evidence, "version": version, "confirmed": False}

        probe_results = self._run_probes(base_url)
        for name, hits in probe_results.items():
            if not hits:
                continue
            entry = candidates.setdefault(name, {"evidence": [], "version": None})
            entry["confirmed"] = True
            entry["evidence"].append("static_file")
            for hit in hits:
                if entry.get("version"):
                    break
                entry["version"] = self._extract_version_from_body(hit["body"])

        detected = self._pick_best(candidates)
        findings = self._build_findings(detected)
        total_risk_score = sum(f["risk_score"] for f in findings)

        return {
            "detected": detected["name"] if detected else None,
            "version": detected["version"] if detected else None,
            "version_status": detected["version_status"] if detected else None,
            "confidence": detected["confidence"] if detected else 0,
            "candidates": [
                {"name": name, "evidence": sorted(set(info["evidence"])), "version": info.get("version")}
                for name, info in candidates.items()
            ],
            "total_risk_score": total_risk_score,
            "recommendations": [f["recommendation"] for f in findings],
            "decision_payload": {"findings": findings, "total_risk_score": total_risk_score},
        }

    def _meta_generator(self, soup) -> Optional[str]:
        tag = soup.find("meta", attrs={"name": lambda value: value and value.lower() == "generator"})
        content = tag.get("content") if tag else None
        return content.strip() if content else None

    def _group_or_none(self, match: re.Match) -> Optional[str]:
        try:
            return match.group(1)
        except IndexError:
            return None

    def _run_probes(self, base_url: str) -> Dict[str, List[Dict[str, Any]]]:
        tasks = [(name, path) for name, paths in STATIC_PROBES.items() for path in paths]
        results: Dict[str, List[Dict[str, Any]]] = {name: [] for name in STATIC_PROBES}

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe, base_url, path): name for name, path in tasks}
            for future in concurrent.futures.as_completed(futures):
                name = futures[future]
                hit = future.result()
                if hit is not None:
                    results[name].append(hit)

        return results

    def _probe(self, base_url: str, path: str) -> Optional[Dict[str, Any]]:
        url = urljoin(base_url, path)
        try:
            response, _ = self.client.get(url)
        except Exception:
            return None
        if response.status_code != 200:
            return None
        return {"url": url, "body": response.text[:5000]}

    def _extract_version_from_body(self, body: str) -> Optional[str]:
        match = re.search(r"([0-9]+\.[0-9]+(?:\.[0-9]+)?)", body)
        return match.group(1) if match else None

    def _pick_best(self, candidates: Dict[str, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not candidates:
            return None

        def score(item: Dict[str, Any]) -> int:
            base = len(set(item["evidence"])) * 10
            return base + (20 if item.get("confirmed") else 0)

        best_name = max(candidates, key=lambda name: score(candidates[name]))
        info = candidates[best_name]
        confidence = min(95, 50 + score(info))
        version = info.get("version")
        version_status = self._classify_version(best_name, version)

        return {
            "name": best_name,
            "version": version,
            "version_status": version_status,
            "confidence": confidence,
        }

    def _classify_version(self, name: str, version: Optional[str]) -> str:
        if not version:
            return "unknown"
        parts = version.split(".")
        try:
            major = int(parts[0])
            minor = int(parts[1]) if len(parts) > 1 else 0
        except ValueError:
            return "unknown"

        eol_major = EOL_MAJOR_VERSIONS.get(name)
        if eol_major is not None and major <= eol_major:
            return "eol"

        latest = LATEST_VERSIONS.get(name)
        if latest and (major, minor) < latest:
            return "outdated"
        return "current"

    def _build_findings(self, detected: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
        if not detected:
            return []

        name = detected["name"]
        version = detected["version"]
        status = detected["version_status"]
        findings: List[Dict[str, Any]] = []

        if status == "eol":
            findings.append(
                self._finding(
                    "cms_eol_version",
                    f"{name} appears to be running an end-of-life major version",
                    f"Detected {name}"
                    + (f" {version}" if version else "")
                    + ", whose major version line no longer receives security support.",
                    "High",
                    f"Upgrade {name} to a currently supported major version as soon as possible.",
                    0.9,
                )
            )
        elif status == "outdated":
            findings.append(
                self._finding(
                    "cms_outdated_version",
                    f"{name} appears to be running an outdated version",
                    f"Detected {name} {version}, which is behind the latest known release.",
                    "High",
                    f"Update {name} to the latest stable version to receive security fixes.",
                    0.75,
                )
            )

        return findings

    def _finding(
        self,
        finding_type: str,
        title: str,
        description: str,
        severity: str,
        recommendation: str,
        confidence_ratio: float,
    ) -> Dict[str, Any]:
        return {
            "type": finding_type,
            "title": title,
            "description": description,
            "severity": severity,
            "risk_score": Scoring.severity_to_score(severity),
            "recommendation": recommendation,
            "category": "CMS",
            "confidence": int(confidence_ratio * 100),
            "metadata": {},
        }
