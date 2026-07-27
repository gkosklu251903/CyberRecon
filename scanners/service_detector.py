import re
from typing import Any, Dict, List, Optional


class ServiceDetector:
    PORT_SERVICE_MAP = {
        21: "FTP",
        22: "SSH",
        23: "TELNET",
        25: "SMTP",
        80: "HTTP",
        110: "POP3",
        143: "IMAP",
        443: "HTTPS",
        993: "IMAPS",
        995: "POP3S",
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        3389: "RDP",
        445: "SMB",
        5900: "VNC",
        8080: "HTTP",
        8000: "HTTP",
        8443: "HTTPS",
    }

    PORT_CATEGORIES = {
        "Web": {80, 443, 8080, 8000, 8443},
        "Database": {3306, 5432, 6379, 27017},
        "Mail": {25, 110, 143, 993, 995},
        "Remote Access": {22, 23, 3389, 5900},
    }

    KNOWN_OLD_VERSION_PATTERNS = [
        "apache/2.4.49",
        "apache/2.4.50",
        "openssh_7",
        "openssh_8.0",
        "openssl 1.0",
        "tomcat/7",
        "nginx/1.14",
        "iis/7",
    ]

    BANNER_SERVICE_PATTERNS = {
        "SSH": ["ssh-"],
        "FTP": ["ftp"],
        "SMTP": ["smtp"],
        "POP3": ["pop3"],
        "IMAP": ["imap"],
        "HTTP": ["http/", "apache", "nginx", "iis", "lighttpd"],
        "MySQL": ["mysql"],
        "PostgreSQL": ["postgresql"],
        "Redis": ["redis"],
        "MongoDB": ["mongodb"],
        "SMB": ["smb", "microsoft-ds"],
        "RDP": ["rdp"],
        "VNC": ["vnc"],
    }

    VERSION_PATTERNS = [
        r"OpenSSH[_-](\d+\.\d+(?:\.\d+)?)",
        r"Apache/(\d+\.\d+\.\d+)",
        r"nginx/(\d+\.\d+\.\d+)",
        r"Microsoft-IIS/(\d+\.\d+)",
        r"PostgreSQL\s*(\d+\.\d+)",
        r"MySQL\s*(\d+\.\d+\.\d+)",
        r"Redis\s*server\s*(\d+\.\d+\.\d+)",
        r"MongoDB\s*(\d+\.\d+\.\d+)",
        r"(?i)version\s*(\d+\.\d+\.\d+)",
    ]

    def detect_service(self, port: int, banner: Optional[str]) -> Dict[str, Any]:
        service_name = self.PORT_SERVICE_MAP.get(port, "Unknown")
        category = self._category_for_port(port)

        if banner:
            banner_lower = banner.lower()
            banner_service = self._service_from_banner(banner_lower)
            if banner_service:
                service_name = banner_service
                category = self._category_for_name(service_name, category)

        version = self._extract_version(banner) if banner else None
        risk_level = self._estimate_risk(service_name, category, version, banner)

        return {
            "port": port,
            "service": service_name,
            "category": category,
            "version": version,
            "banner": banner,
            "risk_level": risk_level,
        }

    def _category_for_port(self, port: int) -> str:
        for category, ports in self.PORT_CATEGORIES.items():
            if port in ports:
                return category
        return "Other"

    def _category_for_name(self, service_name: str, fallback: str) -> str:
        normalized = service_name.upper()
        if normalized in {"HTTP", "HTTPS", "SMB", "SSH", "FTP", "SMTP", "POP3", "IMAP", "RDP", "VNC"}:
            if normalized in {"HTTP", "HTTPS"}:
                return "Web"
            if normalized in {"MySQL", "PostgreSQL", "Redis", "MongoDB"}:
                return "Database"
            if normalized in {"SMTP", "POP3", "IMAP"}:
                return "Mail"
            if normalized in {"SSH", "TELNET", "RDP", "VNC"}:
                return "Remote Access"
        return fallback

    def _service_from_banner(self, banner: str) -> Optional[str]:
        for service_name, patterns in self.BANNER_SERVICE_PATTERNS.items():
            for pattern in patterns:
                if pattern in banner:
                    return service_name
        return None

    def _extract_version(self, banner: Optional[str]) -> Optional[str]:
        if not banner:
            return None
        for pattern in self.VERSION_PATTERNS:
            match = re.search(pattern, banner, re.IGNORECASE)
            if match:
                return match.group(1)
        return None

    def _estimate_risk(
        self,
        service_name: str,
        category: str,
        version: Optional[str],
        banner: Optional[str],
    ) -> str:
        if not service_name or service_name == "Unknown":
            return "Medium"

        banner_lower = banner.lower() if banner else ""
        if version:
            for pattern in self.KNOWN_OLD_VERSION_PATTERNS:
                if pattern in banner_lower:
                    return "High"
            return "Low"

        if category in {"Remote Access", "Database", "Mail"}:
            return "High"

        return "Medium"
