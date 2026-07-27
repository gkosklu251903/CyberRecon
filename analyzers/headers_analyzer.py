from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class HeaderFinding:
    name: str
    present: bool
    value: Optional[str]
    description: str
    severity: str
    risk_score: int
    recommendation: str
    owasp_top10: List[str] = field(default_factory=list)
    comment: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "present": self.present,
            "value": self.value,
            "description": self.description,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "recommendation": self.recommendation,
            "owasp_top10": self.owasp_top10,
            "comment": self.comment,
        }


class HeadersAnalyzer:
    """Analiz edilmek üzere HTTP güvenlik başlıklarını değerlendirir."""

    TOP_REFERRER_POLICIES = {
        "no-referrer",
        "no-referrer-when-downgrade",
        "same-origin",
        "origin",
        "strict-origin",
        "origin-when-cross-origin",
        "strict-origin-when-cross-origin",
        "unsafe-url",
    }

    HEADER_DEFINITION = {
        "Content-Security-Policy": {
            "description": "Kapsamlı bir içerik güvenliği politikası, XSS ve içerik enjeksiyonunu azaltır.",
            "severity": "High",
            "risk_when_missing": 10,
            "recommendation": "Add a strong Content-Security-Policy header to reduce XSS and script injection risks.",
            "owasp_top10": [
                "A05:2021-Security Misconfiguration",
                "A07:2021-Identification and Authentication Failures",
            ],
            "validator": "_validate_csp",
            "weak_risk": 5,
            "weak_comment": "Use a restrictive CSP that includes default-src and avoids unsafe-inline/unsafe-eval.",
        },
        "Strict-Transport-Security": {
            "description": "HSTS, tarayıcıların sadece HTTPS üzerinden bağlantı kurmasını sağlar.",
            "severity": "High",
            "risk_when_missing": 9,
            "recommendation": "Add Strict-Transport-Security with at least 31536000 seconds and includeSubDomains.",
            "owasp_top10": ["A02:2021-Cryptographic Failures", "A05:2021-Security Misconfiguration"],
            "validator": "_validate_hsts",
            "weak_risk": 5,
            "weak_comment": "Use a long max-age and includeSubDomains when the site is served only over HTTPS.",
        },
        "X-Frame-Options": {
            "description": "Clickjacking saldırılarını önlemek için sayfanın çerçeve içinde gösterilmesini kontrol eder.",
            "severity": "Medium",
            "risk_when_missing": 7,
            "recommendation": "Add X-Frame-Options with DENY or SAMEORIGIN.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": "_validate_x_frame_options",
            "weak_risk": 4,
            "weak_comment": "Use DENY or SAMEORIGIN to ensure pages cannot be framed by untrusted sites.",
        },
        "X-Content-Type-Options": {
            "description": "MIME tip karışıklığı saldırılarını azaltmak için tarayıcıya içerik türünü zorlar.",
            "severity": "Medium",
            "risk_when_missing": 6,
            "recommendation": "Add X-Content-Type-Options: nosniff.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": "_validate_x_content_type_options",
            "weak_risk": 3,
            "weak_comment": "Use nosniff to prevent MIME type sniffing.",
        },
        "Referrer-Policy": {
            "description": "Hangi durumlarda referer bilgisinin gönderileceğini belirler.",
            "severity": "Low",
            "risk_when_missing": 4,
            "recommendation": "Add a Referrer-Policy header, ideally strict-origin-when-cross-origin.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": "_validate_referrer_policy",
            "weak_risk": 2,
            "weak_comment": "Prefer strict-origin-when-cross-origin or no-referrer when possible.",
        },
        "Permissions-Policy": {
            "description": "Tarayıcı özelliklerine hangi alan adlarının erişebileceğini sınırlar.",
            "severity": "Low",
            "risk_when_missing": 5,
            "recommendation": "Add Permissions-Policy to restrict sensitive browser features.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": None,
        },
        "Cross-Origin-Embedder-Policy": {
            "description": "Güvenli içerik kaynağı politikası ile tarayıcıya sayfa izolasyonu sağlar.",
            "severity": "Low",
            "risk_when_missing": 4,
            "recommendation": "Add Cross-Origin-Embedder-Policy: require-corp when appropriate.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": None,
        },
        "Cross-Origin-Opener-Policy": {
            "description": "Cross-origin içeriği olan sayfalar arasında izolasyon sağlar.",
            "severity": "Low",
            "risk_when_missing": 4,
            "recommendation": "Add Cross-Origin-Opener-Policy: same-origin when applicable.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": None,
        },
        "Expect-CT": {
            "description": "Certificate Transparency ihlallerini izlemenize yardımcı olur.",
            "severity": "Low",
            "risk_when_missing": 3,
            "recommendation": "Add Expect-CT to monitor certificate transparency compliance.",
            "owasp_top10": ["A05:2021-Security Misconfiguration"],
            "validator": None,
        },
    }

    RISK_LEVELS = [
        (0, "Low"),
        (15, "Medium"),
        (30, "High"),
        (45, "Critical"),
    ]

    def analyze(self, raw_headers: Dict[str, str]) -> Dict[str, Any]:
        normalized_headers = {key.lower(): value for key, value in raw_headers.items()}
        findings: List[HeaderFinding] = []
        total_risk = 0
        owasp_set = set()

        for header_name, metadata in self.HEADER_DEFINITION.items():
            normalized_name = header_name.lower()
            present = normalized_name in normalized_headers
            value = normalized_headers.get(normalized_name)
            validator_name = metadata.get("validator")
            comment = None
            risk_score = 0
            severity = "Low" if present else metadata["severity"]

            if present:
                if validator_name and hasattr(self, validator_name):
                    validator = getattr(self, validator_name)
                    valid, comment = validator(value)
                    if not valid:
                        risk_score = metadata.get("weak_risk", 0)
                        severity = metadata["severity"]
                        comment = comment or metadata.get("weak_comment")
                else:
                    severity = "Low"
            else:
                risk_score = metadata["risk_when_missing"]

            total_risk += risk_score

            if metadata.get("owasp_top10"):
                owasp_set.update(metadata["owasp_top10"])

            findings.append(
                HeaderFinding(
                    name=header_name,
                    present=present,
                    value=value,
                    description=metadata["description"],
                    severity=severity,
                    risk_score=risk_score,
                    recommendation=metadata["recommendation"],
                    owasp_top10=metadata.get("owasp_top10", []),
                    comment=comment,
                )
            )

        recommendations = [
            finding.recommendation
            for finding in findings
            if not finding.present or (finding.comment and finding.risk_score > 0)
        ]

        return {
            "headers": [finding.to_dict() for finding in findings],
            "missing": [finding.name for finding in findings if not finding.present],
            "recommendations": list(dict.fromkeys(recommendations)),
            "total_risk_score": total_risk,
            "risk_level": self.get_risk_level(total_risk),
            "owasp_top10": sorted(owasp_set),
            "decision_payload": {
                "header_findings": [finding.to_dict() for finding in findings],
                "total_risk_score": total_risk,
                "risk_level": self.get_risk_level(total_risk),
                "owasp_top10": sorted(owasp_set),
            },
        }

    def get_risk_level(self, score: int) -> str:
        level = "Critical"
        for threshold, name in self.RISK_LEVELS:
            if score < threshold:
                break
            level = name
        return level

    def _validate_csp(self, value: Optional[str]) -> (bool, Optional[str]):
        if not value:
            return False, "CSP header değeri eksik veya boş."
        normalized = value.lower()
        if "unsafe-inline" in normalized or "unsafe-eval" in normalized:
            return False, "CSP içinde unsafe-inline veya unsafe-eval kullanımı risklidir."
        if "default-src" not in normalized and "script-src" not in normalized:
            return False, "CSP en azından default-src veya script-src yönergesini içermelidir."
        return True, None

    def _validate_hsts(self, value: Optional[str]) -> (bool, Optional[str]):
        if not value:
            return False, "HSTS header değeri eksik veya boş."
        try:
            directives = {
                segment.strip().split("=", 1)[0].lower(): segment.split("=", 1)[1]
                for segment in value.split(";")
                if "=" in segment
            }
            max_age = int(directives.get("max-age", "0"))
        except ValueError:
            return False, "HSTS max-age değeri sayısal olmalıdır."

        if max_age < 31536000:
            return False, "HSTS max-age en az 31536000 olmalıdır."
        return True, None

    def _validate_x_frame_options(self, value: Optional[str]) -> (bool, Optional[str]):
        if not value:
            return False, "X-Frame-Options değeri boş olamaz."
        normalized = value.strip().lower()
        if normalized not in {"deny", "sameorigin", "allow-from"}:
            return False, "X-Frame-Options sadece DENY, SAMEORIGIN veya ALLOW-FROM değerlerini destekler."
        return True, None

    def _validate_x_content_type_options(self, value: Optional[str]) -> (bool, Optional[str]):
        if not value:
            return False, "X-Content-Type-Options değeri boş olamaz."
        if value.strip().lower() != "nosniff":
            return False, "X-Content-Type-Options sadece nosniff olmalıdır."
        return True, None

    def _validate_referrer_policy(self, value: Optional[str]) -> (bool, Optional[str]):
        if not value:
            return False, "Referrer-Policy değeri boş olamaz."
        if value.strip().lower() not in self.TOP_REFERRER_POLICIES:
            return False, "Geçersiz Referrer-Policy değeri."
        return True, None


def main() -> None:
    example_headers = {
        "Content-Security-Policy": "default-src 'self'; script-src 'self';",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Frame-Options": "SAMEORIGIN",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }

    analyzer = HeadersAnalyzer()
    result = analyzer.analyze(example_headers)
    print(result)


if __name__ == "__main__":
    main()
