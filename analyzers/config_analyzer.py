from __future__ import annotations

from typing import Any, Dict, List

from analyzers.sensitive_file_detector import CRITICAL_FILES

TYPE_LABELS = {
    ".env": "Environment Config",
    ".env.local": "Environment Config",
    ".env.production": "Environment Config",
    ".env.dev": "Environment Config",
    ".env.example": "Environment Config (Example)",
    "credentials.json": "Credentials File",
    "secrets.yml": "Secrets File",
    "secrets.json": "Secrets File",
    "id_rsa": "Private Key",
    ".htpasswd": "HTTP Auth Credentials",
    "database.sql": "Database Dump",
    "db.sql": "Database Dump",
    "dump.sql": "Database Dump",
    "backup.sql": "Database Dump",
    "config.php.bak": "Application Config Backup",
    "config.bak": "Application Config Backup",
    "config.old": "Application Config Backup",
    "config.orig": "Application Config Backup",
    "wp-config.php.bak": "Application Config Backup",
    ".npmrc": "Package Manager Config",
    ".dockercfg": "Container Registry Credentials",
    "composer.json.bak": "Application Config Backup",
    ".gitignore": "Version Control Metadata",
}


class ConfigFileAnalyzer:
    """Classifies discovered sensitive/backup files by type, accessibility, and risk level.

    Pure classification layer: it does not re-score or duplicate the findings that
    SensitiveFileDetector/BackupFileDetector already generated.
    """

    def analyze(
        self, sensitive_files_report: Dict[str, Any], backup_files_report: Dict[str, Any]
    ) -> Dict[str, Any]:
        classified: List[Dict[str, Any]] = []

        for item in sensitive_files_report.get("files", []):
            classified.append(self._classify(item, "sensitive"))
        for item in backup_files_report.get("files", []):
            classified.append(self._classify(item, "backup"))

        classified.sort(key=lambda entry: entry["path"])
        accessible = [entry for entry in classified if entry["accessible"]]

        return {
            "files": classified,
            "accessible_count": len(accessible),
            "total_risk_score": 0,
            "recommendations": [],
            "decision_payload": {"findings": [], "total_risk_score": 0},
        }

    def _classify(self, item: Dict[str, Any], origin: str) -> Dict[str, Any]:
        path = item["path"]
        accessible = item["accessible"]
        file_type = TYPE_LABELS.get(path, "Backup Archive" if origin == "backup" else "Unknown")
        risk_level = self._risk_level(path, origin, accessible)
        return {
            "path": path,
            "url": item["url"],
            "status_code": item["status_code"],
            "accessible": accessible,
            "type": file_type,
            "origin": origin,
            "risk_level": risk_level,
        }

    def _risk_level(self, path: str, origin: str, accessible: bool) -> str:
        if not accessible:
            return "None"
        if origin == "backup":
            return "High"
        if path in {".env.example", ".gitignore"}:
            return "Low"
        if path in CRITICAL_FILES:
            return "Critical"
        return "High"
