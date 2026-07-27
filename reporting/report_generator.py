from pathlib import Path
from typing import Any, Dict


def build_report(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "target": scan_result["target"],
        "url": str(scan_result["url"]),
        "http": {
            "url": str(scan_result["url"]),
            "status": scan_result["status"],
            "server": scan_result["server"],
            "content_type": scan_result["content_type"],
            "title": scan_result["title"],
            "language": scan_result["language"],
            "page_size": scan_result["page_size"],
            "time": scan_result["time"],
        },
        "dns": scan_result["network_report"].get("dns_records", {}),
        "ssl": scan_result["network_report"].get("ssl_info", {}),
        "ports": scan_result["port_report"].get("ports", []),
        "technologies": scan_result["technology_report"].get("technologies", []),
        "findings": scan_result["decision_report"].get("findings", []),
        "risk": scan_result["decision_report"].get("risk_summary", {}),
        "recommendations": scan_result["decision_report"].get("recommendations", []),
        "owasp": scan_result["decision_report"].get("owasp_top10", []),
        "mitre": scan_result["decision_report"].get("mitre_techniques", []),
        "asset_summary": scan_result["decision_report"].get("asset_summary", {}),
        "decision": scan_result["decision_report"],
    }
