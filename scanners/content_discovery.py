import concurrent.futures
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

import defusedxml.ElementTree as ET

from core.logger import warning
from scanners.http_client import HTTPClient


class ContentDiscovery:
    """Web içeriği keşfi: robots, sitemap, gizli path ve framework keşfi."""

    DIRECTORY_WORDLIST = [
        "admin",
        "login",
        "dashboard",
        "uploads",
        "backup",
        "config",
        "test",
        "dev",
        "old",
        "private",
        "api",
    ]

    INTERESTING_PATHS = [
        ".git/",
        ".git/HEAD",
        ".git/config",
        ".env",
        ".env.local",
        "backup.zip",
        "db.sql",
        "database.sql",
        "config.php",
        "config.php.bak",
        "config.old",
        "robots.txt",
        "sitemap.xml",
        "phpinfo.php",
        "server-status",
        "composer.json",
        "package.json",
    ]

    DEFAULT_PAGES = [
        "index.php~",
        "index.php.bak",
        "index.old",
        "index.zip",
        "index.tar.gz",
        "backup.tar.gz",
    ]

    API_PATHS = [
        "api",
        "api/v1",
        "api/v2",
        "swagger",
        "openapi.json",
    ]

    FRAMEWORK_HINTS = {
        "WordPress": ["wp-admin", "wp-login.php", "wp-content"],
        "Laravel": ["artisan", "storage", "vendor", ".env"],
        "Django": ["admin/", "static/", "media/"],
    }

    def __init__(
        self,
        client: Optional[HTTPClient] = None,
        threads: int = 20,
        wordlist_path: Optional[str] = None,
    ) -> None:
        self.client = client or HTTPClient()
        self.threads = threads
        self.wordlist = self._load_wordlist(wordlist_path)

    def _load_wordlist(self, wordlist_path: Optional[str]) -> List[str]:
        if not wordlist_path:
            return []
        path = Path(wordlist_path)
        if not path.exists():
            warning(f"Wordlist not found: {wordlist_path} -> using built-in wordlist")
            return []
        entries = []
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            entries.append(stripped)
        return entries

    def discover(self, target: str, response: Any) -> Dict[str, Any]:
        base_url = self._build_base_url(target)
        robots_report = self._fetch_robots(base_url)
        sitemap_report = self._fetch_sitemap(base_url)
        content_paths = self._build_path_list(robots_report, sitemap_report)
        content_report = self._scan_paths(base_url, content_paths)
        framework_report = self._detect_frameworks(content_report, robots_report)
        recommendations = self._build_recommendations(
            robots_report, sitemap_report, content_report, framework_report
        )
        risk_score = self._estimate_risk(robots_report, sitemap_report, content_report, framework_report)
        asset_graph = self._build_asset_graph(
            target, robots_report, sitemap_report, content_report, framework_report
        )

        return {
            "base_url": base_url,
            "robots": robots_report,
            "sitemap": sitemap_report,
            "paths": content_report,
            "frameworks": framework_report,
            "recommendations": recommendations,
            "total_risk_score": risk_score,
            "asset_graph": asset_graph,
            "decision_payload": {
                "content_findings": {
                    "robots": robots_report,
                    "sitemap": sitemap_report,
                    "paths": content_report,
                    "frameworks": framework_report,
                },
                "recommendations": recommendations,
                "total_risk_score": risk_score,
            },
        }

    def _build_base_url(self, target: str) -> str:
        parsed = urlparse(target)
        scheme = parsed.scheme or "https"
        hostname = parsed.hostname or target
        return f"{scheme}://{hostname}"

    def _fetch_robots(self, base_url: str) -> Dict[str, Any]:
        robots_url = urljoin(base_url, "/robots.txt")
        result = {
            "found": False,
            "url": robots_url,
            "disallow": [],
            "allow": [],
            "sitemaps": [],
            "raw": None,
        }

        try:
            response, _ = self.client.get(robots_url)
            if response.status_code == 200:
                result["found"] = True
                result["raw"] = response.text
                self._parse_robots(response.text, result)
        except Exception:
            pass

        return result

    def _parse_robots(self, text: str, result: Dict[str, Any]) -> None:
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if ":" not in stripped:
                continue
            key, value = [part.strip() for part in stripped.split(":", 1)]
            normalized_key = key.lower()
            if normalized_key == "disallow":
                result["disallow"].append(value)
            elif normalized_key == "allow":
                result["allow"].append(value)
            elif normalized_key == "sitemap":
                result["sitemaps"].append(value)

    def _fetch_sitemap(self, base_url: str) -> Dict[str, Any]:
        sitemap_url = urljoin(base_url, "/sitemap.xml")
        result = {
            "found": False,
            "url": sitemap_url,
            "urls": [],
            "api_endpoints": [],
            "errors": None,
        }

        try:
            response, _ = self.client.get(sitemap_url)
            if response.status_code == 200:
                result["found"] = True
                result["urls"] = self._parse_sitemap(response.text)
                result["api_endpoints"] = [url for url in result["urls"] if self._looks_like_api(url)]
        except Exception as exc:
            result["errors"] = str(exc)

        return result

    def _parse_sitemap(self, xml_text: str) -> List[str]:
        urls: List[str] = []
        try:
            root = ET.fromstring(xml_text)
            for loc in root.findall(".//{*}loc"):
                if loc.text:
                    urls.append(loc.text.strip())
        except ET.ParseError:
            pass
        return urls

    def _looks_like_api(self, url: str) -> bool:
        return any(path in url.lower() for path in ["/api", "/swagger", "/openapi"])

    def _build_path_list(self, robots_report: Dict[str, Any], sitemap_report: Dict[str, Any]) -> List[str]:
        if self.wordlist:
            directory_entries = self.wordlist
        else:
            directory_entries = [f"{entry}/" for entry in self.DIRECTORY_WORDLIST]
        paths = set(self.INTERESTING_PATHS + self.DEFAULT_PAGES + self.API_PATHS + directory_entries)
        if robots_report["found"]:
            paths.update([path for path in robots_report["disallow"] if path])
            paths.update([path for path in robots_report["allow"] if path])
        if sitemap_report["found"]:
            paths.update([urlparse(url).path for url in sitemap_report["urls"] if urlparse(url).path])
        normalized = []
        for path in sorted(paths):
            if not path.startswith("/"):
                path = "/" + path
            normalized.append(path)
        return normalized

    def _probe_path(self, base_url: str, path: str) -> Dict[str, Any]:
        target_url = urljoin(base_url, path)
        result = {
            "path": path,
            "url": target_url,
            "status_code": None,
            "content_length": None,
            "redirected": False,
            "reason": None,
        }
        try:
            response, _ = self.client.get(target_url)
            result["status_code"] = response.status_code
            result["content_length"] = len(response.content)
            result["redirected"] = len(getattr(response, "history", [])) > 0
            result["reason"] = response.reason
        except Exception as exc:
            result["reason"] = str(exc)
        return result

    def _scan_paths(self, base_url: str, paths: List[str]) -> List[Dict[str, Any]]:
        results: List[Dict[str, Any]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._probe_path, base_url, path): path for path in paths}
            for future in concurrent.futures.as_completed(futures):
                results.append(future.result())
        return sorted(results, key=lambda item: item["path"])

    def _detect_frameworks(
        self, path_report: List[Dict[str, Any]], robots_report: Dict[str, Any]
    ) -> List[str]:
        findings: List[str] = []
        found_paths = {item["path"] for item in path_report if item["status_code"] == 200}
        if robots_report["found"]:
            found_paths.update(robots_report["disallow"])
        for framework, hints in self.FRAMEWORK_HINTS.items():
            if any(hint in path for hint in hints for path in found_paths):
                findings.append(framework)
        return sorted(set(findings))

    def _estimate_risk(
        self,
        robots_report: Dict[str, Any],
        sitemap_report: Dict[str, Any],
        path_report: List[Dict[str, Any]],
        frameworks: List[str],
    ) -> int:
        score = 0
        if robots_report["found"] and robots_report["disallow"]:
            score += min(len(robots_report["disallow"]) * 2, 10)
        if sitemap_report["found"]:
            score += 3
        for item in path_report:
            if item["path"] == "/.git/" and item["status_code"] == 200:
                score += 30
            if item["path"] == "/.env" and item["status_code"] == 200:
                score += 30
            if (
                item["path"] in {"/config.php", "/config.php.bak", "/config.old"}
                and item["status_code"] == 200
            ):
                score += 15
            if item["status_code"] in {200, 301, 302, 401, 403, 500}:
                score += 1
        if "WordPress" in frameworks:
            score += 5
        if "Laravel" in frameworks:
            score += 5
        if "Django" in frameworks:
            score += 5
        return score

    def _build_recommendations(
        self,
        robots_report: Dict[str, Any],
        sitemap_report: Dict[str, Any],
        path_report: List[Dict[str, Any]],
        frameworks: List[str],
    ) -> List[str]:
        recommendations: List[str] = []
        if robots_report["found"] and robots_report["disallow"]:
            recommendations.append(
                f"{len(robots_report['disallow'])} adet gizli dizin bulundu. Directory Scanner öneriliyor."
            )
        if sitemap_report["found"]:
            recommendations.append("Sitemap bulundu. Sitemap içindeki URL'leri inceleyin.")
        if any(item["path"] == "/.git/" and item["status_code"] == 200 for item in path_report):
            recommendations.append("Git repository exposure detected. Review repository access immediately.")
        if any(item["path"] == "/.env" and item["status_code"] == 200 for item in path_report):
            recommendations.append("Environment file exposed. Sensitive configuration risk is critical.")
        if any(item["path"].startswith("/api") and item["status_code"] == 200 for item in path_report):
            recommendations.append("API endpoints discovered. Validate access control and authentication.")
        if "WordPress" in frameworks:
            recommendations.append("WordPress detected. Run WordPress-specific discovery.")
        if "Laravel" in frameworks:
            recommendations.append("Laravel detected. Inspect artisan and storage exposure.")
        if "Django" in frameworks:
            recommendations.append("Django detected. Check admin and static/media paths.")
        return list(dict.fromkeys(recommendations))

    def _build_asset_graph(
        self,
        target: str,
        robots_report: Dict[str, Any],
        sitemap_report: Dict[str, Any],
        content_report: List[Dict[str, Any]],
        frameworks: List[str],
    ) -> Dict[str, Any]:
        graph = {
            "domain": target,
            "nodes": [],
            "edges": [],
        }
        graph["nodes"].append({"type": "domain", "value": target})
        if robots_report["found"]:
            graph["nodes"].append({"type": "robots", "value": robots_report["url"]})
        if sitemap_report["found"]:
            graph["nodes"].append({"type": "sitemap", "value": sitemap_report["url"]})
        for item in content_report:
            if item["status_code"] == 200:
                graph["nodes"].append({"type": "path", "value": item["path"]})
                graph["edges"].append({"from": target, "to": item["path"]})
        for framework in frameworks:
            graph["nodes"].append({"type": "framework", "value": framework})
            graph["edges"].append({"from": target, "to": framework})
        return graph
