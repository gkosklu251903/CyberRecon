from typing import Any, Dict

SEVERITY_LEVELS = ("Critical", "High", "Medium", "Low")


def _severity_counts(findings: list) -> Dict[str, int]:
    counts = {level: 0 for level in SEVERITY_LEVELS}
    for finding in findings:
        severity = finding.get("severity")
        if severity in counts:
            counts[severity] += 1
    return counts


def build_report(scan_result: Dict[str, Any]) -> Dict[str, Any]:
    secret_discovery_report = scan_result.get("secret_discovery_report", {})
    secret_findings = secret_discovery_report.get("decision_payload", {}).get("findings", [])
    api_report = scan_result.get("api_report", {})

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
        "robots": scan_result.get("content_report", {}).get("robots", {}),
        "sitemap": scan_result.get("content_report", {}).get("sitemap", {}),
        "web_analysis": scan_result.get("web_analysis_report", {}),
        "secret_discovery": secret_discovery_report,
        "secret_discovery_summary": _severity_counts(secret_findings),
        "api": {
            "endpoints": api_report.get("discovery", {}).get("endpoints", []),
            "swagger": api_report.get("swagger", {}),
            "graphql": api_report.get("graphql", {}),
            "rest": api_report.get("rest", {}),
            "authentication": api_report.get("authentication", {}),
            "rate_limit": api_report.get("rate_limit", {}),
            "json_schema": api_report.get("json_schema", {}),
            "risk": {
                "total_risk_score": api_report.get("total_risk_score", 0),
                "findings": api_report.get("decision_payload", {}).get("findings", []),
            },
        },
        "decision": scan_result["decision_report"],
    }
