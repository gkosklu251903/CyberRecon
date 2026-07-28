import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def extract_meta_info(soup) -> Dict[str, Optional[str]]:
    """Extracts common <meta> tag values: generator, author, robots, viewport, description."""

    def _meta(name: str) -> Optional[str]:
        tag = soup.find("meta", attrs={"name": lambda value: value and value.lower() == name})
        content = tag.get("content") if tag else None
        return content.strip() if content else None

    return {
        "generator": _meta("generator"),
        "author": _meta("author"),
        "robots": _meta("robots"),
        "viewport": _meta("viewport"),
        "description": _meta("description"),
    }


@dataclass
class TechFinding:
    name: str
    category: str
    confidence: int
    source: str
    version: Optional[str]
    description: str
    risk_score: int
    recommendation: str
    owasp_top10: List[str] = field(default_factory=list)
    mitre_techniques: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "category": self.category,
            "confidence": self.confidence,
            "source": self.source,
            "version": self.version,
            "description": self.description,
            "risk_score": self.risk_score,
            "recommendation": self.recommendation,
            "owasp_top10": self.owasp_top10,
            "mitre_techniques": self.mitre_techniques,
        }


class TechDetector:
    """HTTP yanıtı ve sayfa içeriğine göre teknoloji keşfi yapar."""

    TECHNOLOGY_PATTERNS = [
        {
            "name": "Cloudflare",
            "category": "CDN/WAF",
            "headers": ["server", "cf-ray", "cf-cache-status"],
            "patterns": [r"cloudflare"],
            "description": "Cloudflare CDN veya WAF kullanımı tespit edildi.",
            "recommendation": "Review Cloudflare security rules and ensure sensitive content is not exposed.",
            "risk_score": 2,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": ["T1090"],
        },
        {
            "name": "Amazon S3",
            "category": "Hosting",
            "headers": ["server"],
            "patterns": [r"amazons3", r"amazonaws"],
            "description": "Amazon S3 tabanlı barındırma veya varlık sunumu tespit edildi.",
            "recommendation": "Verify public bucket policy and object permissions.",
            "risk_score": 3,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": ["T1537"],
        },
        {
            "name": "Nginx",
            "category": "Web Server",
            "headers": ["server"],
            "patterns": [r"nginx"],
            "description": "Nginx web sunucusu tespit edildi.",
            "recommendation": "Check nginx configuration for information leakage and directory listing.",
            "risk_score": 2,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": ["T1609"],
        },
        {
            "name": "Apache",
            "category": "Web Server",
            "headers": ["server"],
            "patterns": [r"apache"],
            "description": "Apache web sunucusu tespit edildi.",
            "recommendation": "Verify server tokens and disable unused modules.",
            "risk_score": 2,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": ["T1609"],
        },
        {
            "name": "WordPress",
            "category": "CMS",
            "headers": ["x-powered-by"],
            "patterns": [r"wordpress", r"wp-content", r"wp-includes"],
            "description": "WordPress CMS kullanımı tespit edildi.",
            "recommendation": "Keep WordPress core, temalar ve eklentiler güncel tutun.",
            "risk_score": 6,
            "owasp_top10": [
                "A05:2021-Security Misconfiguration",
                "A06:2021-Vulnerable and Outdated Components",
            ],
            "mitre_techniques": ["T1190"],
        },
        {
            "name": "jQuery",
            "category": "JavaScript Library",
            "headers": [],
            "patterns": [r"jquery(-[0-9\.]+)?\.js", r"jquery"],
            "description": "jQuery kütüphanesi kullanımı tespit edildi.",
            "recommendation": "Update jQuery to the latest patch version and remove if unused.",
            "risk_score": 3,
            "owasp_top10": ["A06:2021-Vulnerable and Outdated Components"],
            "mitre_techniques": ["T1190"],
        },
        {
            "name": "Bootstrap",
            "category": "Frontend Framework",
            "headers": [],
            "patterns": [r"bootstrap(-[0-9\.]+)?\.js", r"bootstrap(-[0-9\.]+)?\.css"],
            "description": "Bootstrap front-end framework kullanımı tespit edildi.",
            "recommendation": "Doğru sürümü kullanın ve kullanıcı girdilerini sunucu tarafında doğrulayın.",
            "risk_score": 1,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": [],
        },
        {
            "name": "React",
            "category": "Frontend Framework",
            "headers": [],
            "patterns": [r"react", r"react-dom"],
            "description": "React tabanlı frontend uygulaması tespit edildi.",
            "recommendation": "Ensure CORS, CSP ve güvenli token yönetimini doğru yapılandırın.",
            "risk_score": 2,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": [],
        },
        {
            "name": "Express",
            "category": "Backend Framework",
            "headers": ["x-powered-by"],
            "patterns": [r"express"],
            "description": "Express.js backend framework kullanımı tespit edildi.",
            "recommendation": "Disable x-powered-by and apply secure headers in Express.",
            "risk_score": 4,
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "mitre_techniques": ["T1190"],
        },
    ]

    def analyze(self, headers: Dict[str, str], html: str) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in headers.items()}
        findings: List[TechFinding] = []
        sources = self._collect_sources(normalized_headers, html)

        for entry in self.TECHNOLOGY_PATTERNS:
            matched_version = self._match_technology(entry, normalized_headers, sources)
            if matched_version is not None:
                findings.append(
                    TechFinding(
                        name=entry["name"],
                        category=entry["category"],
                        confidence=90 if entry["headers"] else 75,
                        source=matched_version["source"],
                        version=matched_version["version"],
                        description=entry["description"],
                        risk_score=entry["risk_score"],
                        recommendation=entry["recommendation"],
                        owasp_top10=entry["owasp_top10"],
                        mitre_techniques=entry["mitre_techniques"],
                    )
                )

        return {
            "technologies": [finding.to_dict() for finding in findings],
            "total_risk_score": sum(finding.risk_score for finding in findings),
            "decision_payload": {
                "technology_findings": [finding.to_dict() for finding in findings],
                "total_risk_score": sum(finding.risk_score for finding in findings),
            },
        }

    def _collect_sources(self, headers: Dict[str, str], html: str) -> List[Dict[str, str]]:
        sources: List[Dict[str, str]] = []
        for header_name, header_value in headers.items():
            sources.append({"type": "header", "name": header_name, "value": header_value})

        for match in re.finditer(
            r"<meta[^>]+name=[\"']?generator[\"']?[^>]*content=[\"']?([^\"'>]+)[\"']?", html, re.IGNORECASE
        ):
            sources.append({"type": "meta", "name": "generator", "value": match.group(1)})

        for script in re.finditer(r"<script[^>]+src=[\"']?([^\"'>]+)[\"']?", html, re.IGNORECASE):
            sources.append({"type": "script", "value": script.group(1)})

        for link in re.finditer(r"<link[^>]+href=[\"']?([^\"'>]+)[\"']?", html, re.IGNORECASE):
            sources.append({"type": "link", "value": link.group(1)})

        return sources

    def _match_technology(
        self, entry: Dict[str, Any], headers: Dict[str, str], sources: List[Dict[str, str]]
    ) -> Optional[Dict[str, str]]:
        for header_name in entry["headers"]:
            header_value = headers.get(header_name.lower())
            if header_value and any(
                re.search(pattern, header_value, re.IGNORECASE) for pattern in entry["patterns"]
            ):
                version = self._extract_version(header_value)
                return {"source": f"header:{header_name}", "version": version}

        for source in sources:
            value = source.get("value", "")
            if any(re.search(pattern, value, re.IGNORECASE) for pattern in entry["patterns"]):
                version = self._extract_version(value)
                return {"source": source["type"], "version": version}

        return None

    def _extract_version(self, value: str) -> Optional[str]:
        version_match = re.search(r"([0-9]+\.[0-9]+(\.[0-9]+)?)", value)
        if version_match:
            return version_match.group(1)
        return None


def main() -> None:
    example_headers = {
        "Server": "nginx",
        "X-Powered-By": "Express",
    }
    example_html = '<html><head><meta name="generator" content="WordPress 6.2" /><script src="https://code.jquery.com/jquery-3.6.0.min.js"></script></head></html>'
    detector = TechDetector()
    result = detector.analyze(example_headers, example_html)
    print(result)


if __name__ == "__main__":
    main()
