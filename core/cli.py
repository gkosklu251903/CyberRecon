import json
import re
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional

import typer
from rich.panel import Panel
from rich.table import Table

from core.attack_surface.surface_engine import AttackSurfaceEngine
from core.banner import show_banner
from core.config_loader import AppConfig, available_profiles, load_config
from core.ctf.ctf_engine import CTFEngine
from core.ctf.evidence_manager import EvidenceManager
from core.decision.action_planner import ActionPlanner
from core.decision.decision_context import DecisionContext
from core.decision.decision_engine import DecisionEngine, load_decisions, save_decisions
from core.decision.explanation_engine import ExplanationEngine
from core.distributed.coordinator import Coordinator, load_distributed_config
from core.distributed.worker import WorkerNode
from core.history.history_manager import HistoryManager
from core.logger import console, set_level
from core.logger import warning as log_warning
from core.orchestrator.parallel_executor import ParallelExecutor
from core.orchestrator.retry_manager import RetryManager
from core.orchestrator.scan_job import ScanJob, ScanJobStatus
from core.orchestrator.scan_orchestrator import ScanOrchestrator
from core.orchestrator.worker import Worker
from core.passive_recon.scope_manager import ScopeConfig, ScopeManager
from core.posture.posture_aggregator import PostureAggregator
from core.privilege.privilege_engine import PrivilegeEngine
from core.secrets.secret_engine import SecretIntelligenceEngine
from core.target_loader import load_targets
from core.vulnerability.severity_analyzer import load_vulnerability_config
from core.vulnerability.vulnerability_cache import VulnerabilityCache, build_source
from core.vulnerability.vulnerability_engine import VulnerabilityEngine
from core.workflow.workflow_manager import WorkflowManager, WorkflowValidationError
from core.workflow.workflow_state import WorkflowState
from models.evidence import EVIDENCE_TYPES
from models.secret import Secret
from models.target import Target
from plugins.context import PluginContext
from plugins.manager import PluginManager
from reporting import build_report, save_html_report, save_json_report, save_pdf_report
from reporting.renderers.html_renderer import HTMLRenderer
from reporting.renderers.json_renderer import JSONRenderer
from reporting.renderers.pdf_renderer import PDFRenderer
from reporting.report_context import ReportContext
from reporting.report_model import Report
from scanners.scanner import Scanner

app = typer.Typer()


def _write_json(path: Path, payload: Any) -> None:
    with path.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def _parse_ports(value: str) -> list[int] | None:
    items = [item.strip() for item in value.split(",") if item.strip()]
    ports: list[int] = []
    for item in items:
        try:
            port = int(item)
            if 1 <= port <= 65535:
                ports.append(port)
        except ValueError:
            continue
    return sorted(set(ports)) if ports else None


def _build_plugin_manager(config: AppConfig, only: list[str], disabled: list[str]) -> Optional[PluginManager]:
    """Ders 35 item 15's `--plugin`/`--disable-plugin` scan flags - loaded once here so
    both the single- and multi-target scan paths apply the same per-run filtering on top
    of config/plugins.yaml's persistent enable/disable state."""
    if not config.plugins.enabled:
        return None

    manager = PluginManager()
    manager.load_plugins()

    if only:
        wanted = {name.lower() for name in only}
        manager.plugins = [plugin for plugin in manager.plugins if plugin.name.lower() in wanted]
        for name in only:
            if not manager.enable_plugin(name):
                log_warning(f"--plugin {name!r} does not match any discovered plugin")

    for name in disabled:
        if not manager.disable_plugin(name):
            log_warning(f"--disable-plugin {name!r} does not match any discovered plugin")

    return manager


@app.command()
def scan(
    targets: list[str] = typer.Argument(
        ...,
        help="One or more targets (hostname/URL), and/or paths to .txt or .csv target list files.",
    ),
    ports: str = typer.Option(
        "",
        help="Comma-separated list of ports to scan, e.g. 22,80,443.",
        show_default=True,
    ),
    port_range: str = typer.Option(
        "",
        help="Port range to scan, e.g. 1-100.",
        show_default=True,
    ),
    output_format: str = typer.Option(
        "table",
        help="Output format: table or json",
        show_default=True,
    ),
    report_dir: Path = typer.Option(
        Path("output"),
        help="Directory to save generated reports.",
        show_default=True,
    ),
    html: Optional[bool] = typer.Option(
        None,
        "--html/--no-html",
        help="Generate an HTML report (default: from config).",
    ),
    pdf: Optional[bool] = typer.Option(
        None,
        "--pdf/--no-pdf",
        help="Generate a PDF report (default: from config).",
    ),
    json_report: Optional[bool] = typer.Option(
        None,
        "--json-report/--no-json-report",
        help="Generate a JSON report (default: from config).",
    ),
    all_reports: bool = typer.Option(
        False,
        "--all",
        help="Generate HTML, PDF, and JSON reports.",
    ),
    output_file: Path = typer.Option(
        None,
        help="Optional output file path for direct JSON output.",
    ),
    profile: Optional[str] = typer.Option(
        None,
        "--profile",
        help=f"Scan profile ({', '.join(available_profiles())}).",
    ),
    threads: Optional[int] = typer.Option(None, help="Override scanner.threads."),
    timeout: Optional[float] = typer.Option(None, help="Override scanner.timeout (seconds)."),
    retries: Optional[int] = typer.Option(None, help="Override scanner.retries."),
    user_agent: Optional[str] = typer.Option(None, help="Override scanner.user_agent."),
    wordlist: Optional[str] = typer.Option(
        None, help="Path to a wordlist file for content discovery, e.g. wordlists/ctf.txt."
    ),
    ports_scan: Optional[bool] = typer.Option(
        None,
        "--ports-scan/--no-ports-scan",
        help="Enable/disable the port scanning module (default: from config/profile).",
    ),
    content_scan: Optional[bool] = typer.Option(
        None,
        "--content-scan/--no-content-scan",
        help="Enable/disable the content discovery module (default: from config/profile).",
    ),
    web_analysis_scan: Optional[bool] = typer.Option(
        None,
        "--web-analysis/--no-web-analysis",
        help="Enable/disable the advanced web analysis module (JS, cookies, CSP, CORS, "
        "forms, etc.; default: from config/profile).",
    ),
    secret_discovery_scan: Optional[bool] = typer.Option(
        None,
        "--secret-discovery/--no-secret-discovery",
        help="Enable/disable the secret discovery module (sensitive files, backups, git "
        "exposure, directory listing, secret scanning; default: from config/profile).",
    ),
    secret_intelligence_scan: Optional[bool] = typer.Option(
        None,
        "--secret-intelligence/--no-secret-intelligence",
        help="Enable/disable Credential & Secret Intelligence (masked/fingerprinted "
        "secret detection with confidence scoring; default: from config/profile).",
    ),
    api_discovery_scan: Optional[bool] = typer.Option(
        None,
        "--api-discovery/--no-api-discovery",
        help="Enable/disable the API discovery module (REST/GraphQL/Swagger discovery, "
        "auth/rate-limit detection; default: from config/profile).",
    ),
    tech_fingerprint_scan: Optional[bool] = typer.Option(
        None,
        "--tech-fingerprint/--no-tech-fingerprint",
        help="Enable/disable the CMS & framework fingerprint module (CMS, backend/frontend "
        "framework, language, server, CDN, WAF, database hints; default: from config/profile).",
    ),
    auth_session_scan: Optional[bool] = typer.Option(
        None,
        "--auth-session/--no-auth-session",
        help="Enable/disable the authentication & session security module (login/auth "
        "endpoint discovery, session cookies, JWT, CSRF, MFA hints; default: from config/profile).",
    ),
    threat_intel_scan: Optional[bool] = typer.Option(
        None,
        "--threat-intel/--no-threat-intel",
        help="Enable/disable the passive threat intelligence module (ASN/organization, "
        "reverse DNS, certificate SAN, CDN detection, passive subdomains; default: from "
        "config/profile).",
    ),
    passive_recon_scan: Optional[bool] = typer.Option(
        None,
        "--passive-recon/--no-passive-recon",
        help="Enable/disable the passive recon asset inventory (domain/subdomain/IP/ASN/"
        "certificate/organization discovery, deduplication, scope control; default: from "
        "config/profile).",
    ),
    no_plugins: bool = typer.Option(
        False,
        "--no-plugins",
        help="Disable the plugin system for this run.",
    ),
    only_plugins: list[str] = typer.Option(
        [],
        "--plugin",
        help="Only run this plugin (repeatable, Ders 35 item 15). Default runs every enabled plugin.",
    ),
    disabled_plugins: list[str] = typer.Option(
        [],
        "--disable-plugin",
        help="Disable this plugin for this run only, without touching config/plugins.yaml (repeatable).",
    ),
    parallel_scan: Optional[bool] = typer.Option(
        None,
        "--parallel/--no-parallel",
        help="Run multiple targets concurrently across a worker pool, multi-target mode "
        "only (default: from config; Ders 30's parallel scan engine).",
    ),
    workers: Optional[int] = typer.Option(
        None,
        "--workers",
        help="Max targets scanned at once when --parallel is on (default: from config).",
    ),
    job_timeout: Optional[float] = typer.Option(
        None,
        "--job-timeout",
        help="Max seconds a single target may run before being marked TIMEOUT, multi-target mode only.",
    ),
    job_retries: Optional[int] = typer.Option(
        None,
        "--job-retries",
        help="Retry attempts for a target that fails or times out, multi-target mode only (default: from config).",
    ),
) -> None:
    show_banner()

    overrides: dict[str, Any] = {}

    def _set(section: str, key: str, value: Any) -> None:
        if value is not None:
            overrides.setdefault(section, {})[key] = value

    def _set_nested(path: tuple[str, ...], value: Any) -> None:
        if value is None:
            return
        cursor = overrides
        for key in path[:-1]:
            cursor = cursor.setdefault(key, {})
        cursor[path[-1]] = value

    _set("scanner", "threads", threads)
    _set("scanner", "timeout", timeout)
    _set("scanner", "retries", retries)
    _set("scanner", "user_agent", user_agent)
    _set("scanner", "wordlist", wordlist)
    _set("modules", "ports", ports_scan)
    _set("modules", "content", content_scan)
    _set("modules", "web_analysis", web_analysis_scan)
    _set("modules", "secret_discovery", secret_discovery_scan)
    _set("modules", "secret_intelligence", secret_intelligence_scan)
    _set("modules", "api_discovery", api_discovery_scan)
    _set("modules", "tech_fingerprint", tech_fingerprint_scan)
    _set("modules", "auth_session", auth_session_scan)
    _set("modules", "threat_intel", threat_intel_scan)
    _set("passive_recon", "enabled", passive_recon_scan)
    _set_nested(("scan", "parallel", "enabled"), parallel_scan)
    _set_nested(("scan", "parallel", "max_workers"), workers)
    _set_nested(("scan", "parallel", "timeout"), job_timeout)
    _set_nested(("scan", "parallel", "retry", "max_attempts"), job_retries)
    if no_plugins:
        overrides.setdefault("plugins", {})["enabled"] = False

    parsed_ports = _parse_ports(ports)
    if (parsed_ports or port_range) and ports_scan is None:
        overrides.setdefault("modules", {})["ports"] = True

    config = load_config(profile=profile, overrides=overrides)
    set_level(config.logging.level)
    for message in config.warnings:
        log_warning(message)

    console.print(
        f"[dim]Profile: {config.profile or 'default'} | "
        f"threads={config.scanner.threads} timeout={config.scanner.timeout}s "
        f"retries={config.scanner.retries}[/dim]"
    )

    target_strings = load_targets(targets) or list(config.scan.default_targets)
    if not target_strings:
        console.print("[red]No valid targets found.[/red]")
        raise typer.Exit(code=1)

    scope_manager = None
    if config.scan.allowed_domains:
        scope_manager = ScopeManager(
            ScopeConfig(
                allowed_domains=config.scan.allowed_domains, allow_subdomains=config.scan.allow_subdomains
            )
        )

    orchestrator = ScanOrchestrator(scope_manager=scope_manager)
    scan_id, jobs, rejected = orchestrator.prepare(target_strings)

    for entry in rejected:
        console.print(f"[yellow]Skipping {entry['target']!r}: {entry['reason']}[/yellow]")
    if not jobs:
        console.print("[red]No valid, in-scope targets to scan.[/red]")
        raise typer.Exit(code=1)

    resolved_html = config.reports.html if html is None else html
    resolved_pdf = config.reports.pdf if pdf is None else pdf
    resolved_json = config.reports.json if json_report is None else json_report
    report_dir.mkdir(parents=True, exist_ok=True)

    if len(jobs) > 1:
        _scan_multi_target(
            jobs,
            scan_id=scan_id,
            rejected=rejected,
            orchestrator=orchestrator,
            config=config,
            parsed_ports=parsed_ports,
            port_range=port_range or None,
            only_plugins=only_plugins,
            disabled_plugins=disabled_plugins,
            report_dir=report_dir,
            resolved_html=resolved_html,
            resolved_pdf=resolved_pdf,
            resolved_json=resolved_json,
            all_reports=all_reports,
            output_format=output_format,
            output_file=output_file,
        )
        return

    target = jobs[0].target.url
    plugin_manager = _build_plugin_manager(config, only_plugins, disabled_plugins)
    scanner = Scanner(config, plugin_manager=plugin_manager)
    result = scanner.scan(target, ports=parsed_ports, port_range=port_range or None, scan_id=scan_id)

    history_manager = HistoryManager()
    history_manager.record(target=jobs[0].target.host, scan_result=result)
    historical = history_manager.compare(jobs[0].target.host)
    if historical.get("available"):
        _print_risk_trend(historical)

    report_payload = build_report(
        result, historical=historical, lifecycles=history_manager.get_lifecycles(jobs[0].target.host)
    )

    posture = report_payload["security_posture"]["security_posture"]
    PostureAggregator().record_snapshot(
        scan_id=scan_id, target=jobs[0].target.host, score=posture["score"], grade=posture["grade"]
    )
    _print_security_posture(report_payload["security_posture"])

    if scanner.plugin_manager is not None:
        scanner.plugin_manager.run_hook("on_before_report", {"target": target})

    if all_reports or resolved_json:
        json_path = report_dir / f"{_make_report_filename(target)}.json"
        save_json_report(report_payload, json_path)
        console.print(f"[green]JSON report saved to {json_path}[/green]")
    if all_reports or resolved_html:
        html_path = report_dir / f"{_make_report_filename(target)}.html"
        save_html_report(report_payload, html_path)
        console.print(f"[green]HTML report saved to {html_path}[/green]")
    if all_reports or resolved_pdf:
        pdf_path = report_dir / f"{_make_report_filename(target)}.pdf"
        save_pdf_report(report_payload, pdf_path)
        console.print(f"[green]PDF report saved to {pdf_path}[/green]")

    if scanner.plugin_manager is not None:
        scanner.plugin_manager.run_hook("on_after_report", {"target": target})

    if output_format == "json":
        payload = {
            "target": result["target"],
            "summary": {
                "status": result["status"],
                "time": result["time"],
                "server": result["server"],
                "title": result["title"],
                "language": result["language"],
                "page_size": result["page_size"],
            },
            "headers": result["headers_report"],
            "technologies": result["technology_report"],
            "network": result["network_report"],
            "content": result["content_report"],
            "ports": result["port_report"],
            "web_analysis": result["web_analysis_report"],
            "secret_discovery": result["secret_discovery_report"],
            "api_discovery": result["api_report"],
            "tech_fingerprint": result["tech_fingerprint_report"],
            "auth_session": result["auth_session_report"],
            "threat_intel": result["threat_intel"],
            "passive_recon": result["passive_recon"],
            "decision": result["decision_report"],
        }
        if output_file:
            _write_json(output_file, payload)
            console.print(f"[green]JSON report saved to {output_file}[/green]")
        else:
            console.print_json(json.dumps(payload, ensure_ascii=False))
        return

    table = Table(title="HTTP Information")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Target", result["target"])
    table.add_row("URL", result["url"])
    table.add_row("Status Code", str(result["status"]))
    table.add_row("Response Time", f"{result['time']} sec")
    table.add_row("Server", result["server"])
    table.add_row("Content-Type", result["content_type"])
    table.add_row("Title", result["title"])
    table.add_row("Language", result["language"])
    table.add_row("Page Size", f"{result['page_size']} Bytes")

    console.print(table)

    header_table = Table(title="Security Headers")
    header_table.add_column("Header")
    header_table.add_column("Status")
    for header in result["headers_report"]["headers"]:
        header_table.add_row(header["name"], "Present" if header["present"] else "Missing")
    console.print(header_table)

    tech_table = Table(title="Technologies")
    tech_table.add_column("Technology")
    tech_table.add_column("Category")
    tech_table.add_column("Confidence")
    for tech in result["technology_report"]["technologies"]:
        tech_table.add_row(tech["name"], tech["category"], str(tech["confidence"]))
    console.print(tech_table)

    _print_web_analysis_tables(result.get("web_analysis_report", {}))
    _print_secret_discovery_tables(result.get("secret_discovery_report", {}))
    _print_api_discovery_tables(result.get("api_report", {}))
    _print_tech_fingerprint_tables(result.get("tech_fingerprint_report", {}))
    _print_auth_session_tables(result.get("auth_session_report", {}))
    _print_threat_intel_tables(result.get("threat_intel", {}))
    _print_passive_recon_tables(result.get("passive_recon", {}))

    network = result["network_report"]
    dns_table = Table(title="DNS Information")
    dns_table.add_column("Record")
    dns_table.add_column("Value")
    for record_type, values in network["dns_records"].items():
        if values:
            dns_table.add_row(record_type, ", ".join(values))
    console.print(dns_table)

    ip_table = Table(title="IP / Reverse DNS")
    ip_table.add_column("IP Address")
    ip_table.add_column("Reverse DNS")
    for ip_address, reverse_host in network["reverse_dns"].items():
        ip_table.add_row(ip_address, reverse_host or "-")
    console.print(ip_table)

    ssl_table = Table(title="SSL Information")
    ssl_table.add_column("Field")
    ssl_table.add_column("Value")
    ssl = network["ssl_info"]
    ssl_table.add_row("Present", str(ssl["present"]))
    ssl_table.add_row("Issuer", ssl.get("issuer") or "-")
    ssl_table.add_row("Valid From", ssl.get("valid_from") or "-")
    ssl_table.add_row("Valid Until", ssl.get("valid_until") or "-")
    ssl_table.add_row("Days Left", str(ssl.get("days_left") if ssl.get("days_left") is not None else "-"))
    ssl_table.add_row("TLS Version", ssl.get("tls_version") or "-")
    ssl_table.add_row("HSTS", "Present" if network["hsts_present"] else "Missing")
    console.print(ssl_table)

    if network["cdns"]:
        cdn_table = Table(title="Detected CDNs")
        cdn_table.add_column("Provider")
        for cdn in network["cdns"]:
            cdn_table.add_row(cdn)
        console.print(cdn_table)

    summary_table = Table(title="Decision Summary")
    summary_table.add_column("Metric")
    summary_table.add_column("Value")
    decision = result["decision_report"]
    summary_table.add_row("Header Risk", str(decision["header_score"]))
    summary_table.add_row("Technology Risk", str(decision["technology_score"]))
    summary_table.add_row("Network Risk", str(decision["network_score"]))
    summary_table.add_row("Content Risk", str(decision.get("content_score", 0)))
    summary_table.add_row("Service Risk", str(decision.get("service_score", 0)))
    summary_table.add_row("Web Analysis Risk", str(decision.get("web_analysis_score", 0)))
    summary_table.add_row("Secret Discovery Risk", str(decision.get("secret_discovery_score", 0)))
    summary_table.add_row("API Discovery Risk", str(decision.get("api_score", 0)))
    summary_table.add_row("Tech Fingerprint Risk", str(decision.get("tech_fingerprint_score", 0)))
    summary_table.add_row("Auth/Session Risk", str(decision.get("auth_session_score", 0)))
    summary_table.add_row("Total Risk", str(decision["total_risk_score"]))
    summary_table.add_row("Risk Level", decision["risk_level"])
    summary_table.add_row("OWASP Top 10", ", ".join(decision["owasp_top10"]))
    summary_table.add_row("MITRE Techniques", ", ".join(decision["mitre_techniques"]))
    console.print(summary_table)

    if result["port_report"]["ports"]:
        port_table = Table(title="Port Scan")
        port_table.add_column("Port")
        port_table.add_column("Status")
        port_table.add_column("Service")
        port_table.add_column("Version")
        port_table.add_column("Risk")
        for port_entry in result["port_report"]["ports"]:
            service = port_entry["service_info"]
            port_table.add_row(
                str(port_entry["port"]),
                port_entry["status"],
                service.get("service", "Unknown"),
                service.get("version") or "-",
                service.get("risk_level", "Unknown"),
            )
        console.print(port_table)

    if all_reports or resolved_html or resolved_pdf or resolved_json:
        console.print(f"[green]Reports written to {report_dir.resolve()}[/green]")

    if decision["recommendations"]:
        console.print("\n[bold]Recommendations[/bold]")
        for recommendation in decision["recommendations"]:
            console.print(f"• {recommendation}")


def _print_web_analysis_tables(web_analysis: dict[str, Any]) -> None:
    if not web_analysis:
        return

    meta = web_analysis.get("meta", {})
    if any(meta.values()):
        meta_table = Table(title="Meta Tags")
        meta_table.add_column("Field")
        meta_table.add_column("Value")
        for field_name in ("generator", "author", "robots", "viewport", "description"):
            meta_table.add_row(field_name.capitalize(), meta.get(field_name) or "-")
        console.print(meta_table)

    cookies = web_analysis.get("cookies", {}).get("cookies", [])
    if cookies:
        cookie_table = Table(title="Cookies")
        cookie_table.add_column("Name")
        cookie_table.add_column("Secure")
        cookie_table.add_column("HttpOnly")
        cookie_table.add_column("SameSite")
        for cookie in cookies:
            cookie_table.add_row(
                cookie["name"],
                "✓" if cookie["secure"] else "✗",
                "✓" if cookie["http_only"] else "✗",
                cookie.get("same_site") or "-",
            )
        console.print(cookie_table)

    csp = web_analysis.get("csp", {})
    csp_table = Table(title="Content-Security-Policy")
    csp_table.add_column("Field")
    csp_table.add_column("Value")
    csp_table.add_row("Present", "Yes" if csp.get("present") else "No")
    if csp.get("issues"):
        csp_table.add_row("Issues", "; ".join(csp["issues"]))
    console.print(csp_table)

    cors = web_analysis.get("cors", {})
    cors_table = Table(title="CORS Configuration")
    cors_table.add_column("Field")
    cors_table.add_column("Value")
    cors_table.add_row("Access-Control-Allow-Origin", cors.get("access_control_allow_origin") or "-")
    cors_table.add_row("Allow-Credentials", str(cors.get("access_control_allow_credentials")))
    cors_table.add_row("Reflects Arbitrary Origin", str(cors.get("reflects_arbitrary_origin")))
    console.print(cors_table)

    redirects = web_analysis.get("redirects", {})
    if redirects.get("hops"):
        redirect_table = Table(title="Redirect Chain")
        redirect_table.add_column("#")
        redirect_table.add_column("URL")
        redirect_table.add_column("Status")
        for index, hop in enumerate(redirects.get("chain", []), start=1):
            redirect_table.add_row(str(index), hop["url"], str(hop["status_code"]))
        console.print(redirect_table)

    forms_payload = web_analysis.get("forms", {})
    forms = forms_payload.get("forms", [])
    if forms:
        form_table = Table(title="Forms")
        form_table.add_column("Method")
        form_table.add_column("Action")
        form_table.add_column("Password Field")
        form_table.add_column("Login Form")
        for form in forms:
            form_table.add_row(
                form["method"],
                form["action"],
                "✓" if form["has_password_field"] else "✗",
                "✓" if form["is_login_form"] else "✗",
            )
        console.print(form_table)

    login_pages = forms_payload.get("login_pages", [])
    if login_pages:
        login_table = Table(title="Discovered Login Endpoints")
        login_table.add_column("Path")
        login_table.add_column("Status")
        for page in login_pages:
            login_table.add_row(page["path"], str(page["status_code"]))
        console.print(login_table)

    comments = web_analysis.get("html_comments", {}).get("comments", [])
    flagged_comments = [c for c in comments if c["flagged"]]
    if flagged_comments:
        comment_table = Table(title="Flagged HTML Comments")
        comment_table.add_column("Comment")
        comment_table.add_column("Keywords")
        for comment in flagged_comments:
            comment_table.add_row(comment["text"][:80], ", ".join(comment["keywords"]))
        console.print(comment_table)

    js = web_analysis.get("javascript", {})
    js_table = Table(title="JavaScript")
    js_table.add_column("Metric")
    js_table.add_column("Value")
    js_table.add_row("Inline Scripts", str(js.get("inline_count", 0)))
    js_table.add_row("External Scripts", str(len(js.get("internal", [])) + len(js.get("external", []))))
    js_table.add_row("Minified", str(js.get("minified_count", 0)))
    console.print(js_table)

    assets = web_analysis.get("assets", {})
    if assets.get("external_domains"):
        domain_table = Table(title="External Domains")
        domain_table.add_column("Domain")
        for domain in assets["external_domains"]:
            domain_table.add_row(domain)
        console.print(domain_table)

    favicon = web_analysis.get("favicon", {})
    if favicon.get("found"):
        favicon_table = Table(title="Favicon")
        favicon_table.add_column("Field")
        favicon_table.add_column("Value")
        favicon_table.add_row("URL", favicon.get("url") or "-")
        favicon_table.add_row("mmh3 Hash", str(favicon.get("mmh3_hash")))
        favicon_table.add_row("SHA-256", favicon.get("sha256") or "-")
        console.print(favicon_table)


def _print_secret_discovery_tables(secret_discovery: dict[str, Any]) -> None:
    if not secret_discovery:
        return

    findings = secret_discovery.get("decision_payload", {}).get("findings", [])
    if findings:
        severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for finding in findings:
            if finding.get("severity") in severity_counts:
                severity_counts[finding["severity"]] += 1
        severity_table = Table(title="Secret Discovery")
        severity_table.add_column("Severity")
        severity_table.add_column("Count")
        for level, count in severity_counts.items():
            severity_table.add_row(level, str(count))
        console.print(severity_table)

    sensitive_files = [
        item for item in secret_discovery.get("sensitive_files", {}).get("files", []) if item["accessible"]
    ]
    if sensitive_files:
        sensitive_table = Table(title="Sensitive Files")
        sensitive_table.add_column("Path")
        sensitive_table.add_column("Status")
        for item in sensitive_files:
            sensitive_table.add_row(item["path"], str(item["status_code"]))
        console.print(sensitive_table)

    backups = [item for item in secret_discovery.get("backups", {}).get("files", []) if item["accessible"]]
    if backups:
        backup_table = Table(title="Backup Files")
        backup_table.add_column("Path")
        backup_table.add_column("Status")
        for item in backups:
            backup_table.add_row(item["path"], str(item["status_code"]))
        console.print(backup_table)

    git_exposure = secret_discovery.get("git_exposure", {})
    if git_exposure.get("exposed"):
        console.print("[red]Possible Git repository exposure detected (see report for details).[/red]")

    listed_dirs = [
        item
        for item in secret_discovery.get("directory_listing", {}).get("directories", [])
        if item["listing_detected"]
    ]
    if listed_dirs:
        dir_table = Table(title="Directory Listing")
        dir_table.add_column("Path")
        for item in listed_dirs:
            dir_table.add_row(item["path"])
        console.print(dir_table)

    matches = secret_discovery.get("secrets", {}).get("matches", [])
    if matches:
        secret_table = Table(title="Possible Secrets & Environment Variables")
        secret_table.add_column("Kind")
        secret_table.add_column("Masked Value")
        secret_table.add_column("Confidence")
        secret_table.add_column("Source")
        for match in matches:
            secret_table.add_row(match["kind"], match["masked_value"], match["confidence"], match["source"])
        console.print(secret_table)


def _print_api_discovery_tables(api_report: dict[str, Any]) -> None:
    if not api_report:
        return

    discovery = api_report.get("discovery", {})
    accessible = [item for item in discovery.get("endpoints", []) if item["accessible"]]
    if accessible:
        endpoint_table = Table(title="API Endpoints")
        endpoint_table.add_column("Path")
        endpoint_table.add_column("Status")
        endpoint_table.add_column("Content-Type")
        for item in accessible:
            endpoint_table.add_row(item["path"], str(item["status_code"]), item.get("content_type") or "-")
        console.print(endpoint_table)

    swagger = api_report.get("swagger", {})
    if swagger.get("found"):
        swagger_table = Table(title="Swagger / OpenAPI")
        swagger_table.add_column("Field")
        swagger_table.add_column("Value")
        swagger_table.add_row("URL", swagger.get("url") or "-")
        swagger_table.add_row("API Name", swagger.get("api_name") or "-")
        swagger_table.add_row("Version", swagger.get("api_version") or "-")
        swagger_table.add_row("Endpoint Count", str(swagger.get("endpoint_count", 0)))
        swagger_table.add_row("Authentication", ", ".join(swagger.get("authentication", [])) or "-")
        console.print(swagger_table)

    graphql = api_report.get("graphql", {})
    if graphql.get("detected"):
        graphql_table = Table(title="GraphQL")
        graphql_table.add_column("Endpoint")
        graphql_table.add_column("Method")
        graphql_table.add_column("Content-Type")
        graphql_table.add_column("Introspection Enabled")
        for endpoint in graphql.get("endpoints", []):
            graphql_table.add_row(
                endpoint["path"],
                endpoint["http_method"],
                endpoint.get("content_type") or "-",
                "✓" if endpoint["introspection_enabled"] else "✗",
            )
        console.print(graphql_table)

    rest_endpoints = [item for item in api_report.get("rest", {}).get("endpoints", []) if item["methods"]]
    if rest_endpoints:
        rest_table = Table(title="Allowed HTTP Methods")
        rest_table.add_column("Path")
        rest_table.add_column("Allowed Methods")
        for item in rest_endpoints:
            rest_table.add_row(item["path"], ", ".join(item["methods"]))
        console.print(rest_table)

    authentication = api_report.get("authentication", {})
    auth_table = Table(title="API Authentication")
    auth_table.add_column("Field")
    auth_table.add_column("Value")
    auth_table.add_row(
        "Detected Mechanisms", ", ".join(authentication.get("mechanisms", [])) or "None detected"
    )
    auth_table.add_row(
        "Protected Endpoints (401/403)", str(authentication.get("protected_endpoint_count", 0))
    )
    console.print(auth_table)


def _print_tech_fingerprint_tables(tech_report: dict[str, Any]) -> None:
    if not tech_report:
        return

    cms = tech_report.get("cms", {})
    backend = tech_report.get("frameworks", {}).get("backend", {})
    frontend = tech_report.get("frameworks", {}).get("frontend", {}).get("detected", [])
    server = tech_report.get("server", {}).get("server")
    cdns = tech_report.get("server", {}).get("cdn", [])
    language = tech_report.get("language", {})
    waf = tech_report.get("waf", {}).get("detected", [])
    database = tech_report.get("database", {})

    fingerprint_table = Table(title="CMS & Framework Fingerprint")
    fingerprint_table.add_column("Field")
    fingerprint_table.add_column("Value")
    fingerprint_table.add_row(
        "CMS",
        (
            f"{cms.get('detected')} {cms.get('version') or ''} ({cms.get('version_status') or '-'})"
            if cms.get("detected")
            else "None detected"
        ),
    )
    fingerprint_table.add_row(
        "Backend Framework",
        (
            f"{backend.get('detected')} {backend.get('version') or ''}".strip()
            if backend.get("detected")
            else "None detected"
        ),
    )
    fingerprint_table.add_row("Frontend", ", ".join(item["name"] for item in frontend) or "None detected")
    fingerprint_table.add_row(
        "Web Server", f"{server['name']} {server.get('version') or ''}".strip() if server else "Unknown"
    )
    fingerprint_table.add_row(
        "CDN / Reverse Proxy", ", ".join(item["name"] for item in cdns) or "None detected"
    )
    fingerprint_table.add_row("Language", language.get("detected") or "Unknown")
    fingerprint_table.add_row("WAF", ", ".join(item["name"] for item in waf) or "None detected")
    fingerprint_table.add_row(
        "Database Hints",
        ", ".join(database.get("detected_from_errors", [])) or database.get("inferred") or "None",
    )
    console.print(fingerprint_table)


def _print_auth_session_tables(auth_report: dict[str, Any]) -> None:
    if not auth_report:
        return

    summary = auth_report.get("summary", {})
    summary_table = Table(title="Authentication Summary")
    summary_table.add_column("Field")
    summary_table.add_column("Value")
    summary_table.add_row("Login Page", summary.get("login_page", "-"))
    summary_table.add_row("Session", summary.get("session", "-"))
    summary_table.add_row("JWT", summary.get("jwt", "-"))
    summary_table.add_row("CSRF", summary.get("csrf", "-"))
    summary_table.add_row("MFA", summary.get("mfa", "-"))
    console.print(summary_table)

    accessible_endpoints = [
        item for item in auth_report.get("discovery", {}).get("endpoints", []) if item["accessible"]
    ]
    if accessible_endpoints:
        endpoint_table = Table(title="Authentication Endpoints")
        endpoint_table.add_column("Path")
        endpoint_table.add_column("Category")
        endpoint_table.add_column("Status")
        for item in accessible_endpoints:
            endpoint_table.add_row(item["path"], item["category"], str(item["status_code"]))
        console.print(endpoint_table)

    session = auth_report.get("session", {})
    session_cookies = [c for c in session.get("cookies", []) if c["is_session_cookie"]]
    if session_cookies:
        cookie_table = Table(title="Session Cookies")
        cookie_table.add_column("Name")
        cookie_table.add_column("Secure")
        cookie_table.add_column("HttpOnly")
        cookie_table.add_column("SameSite")
        cookie_table.add_column("Persistence")
        for cookie in session_cookies:
            cookie_table.add_row(
                cookie["name"],
                "✓" if cookie["secure"] else "✗",
                "✓" if cookie["http_only"] else "✗",
                cookie.get("same_site") or "-",
                cookie["persistence"],
            )
        console.print(cookie_table)

    jwt = auth_report.get("jwt", {})
    if jwt.get("detected"):
        jwt_table = Table(title="JWT Analysis")
        jwt_table.add_column("Token")
        jwt_table.add_column("Algorithm")
        jwt_table.add_column("Expiration")
        jwt_table.add_column("Issuer")
        for token in jwt.get("tokens", []):
            jwt_table.add_row(
                token["masked_token"],
                token.get("algorithm") or "-",
                str(token.get("expiration") or "-"),
                token.get("issuer") or "-",
            )
        console.print(jwt_table)


def _print_threat_intel_tables(threat_intel_report: dict[str, Any]) -> None:
    if not threat_intel_report:
        return

    ip_entries = threat_intel_report.get("ip", [])
    if ip_entries:
        ip_table = Table(title="IP Intelligence")
        ip_table.add_column("IP")
        ip_table.add_column("ASN")
        ip_table.add_column("Organization")
        ip_table.add_column("Hosting Type")
        ip_table.add_column("Confidence")
        for entry in ip_entries:
            ip_table.add_row(
                entry.get("address", "-"),
                entry.get("asn") or "-",
                entry.get("organization") or "-",
                entry.get("hosting_type", "Unknown"),
                f"{entry.get('confidence', 0.0):.2f}",
            )
        console.print(ip_table)

    certificate = threat_intel_report.get("certificate", {})
    if certificate.get("fingerprint_sha256"):
        cert_table = Table(title="Certificate Intelligence")
        cert_table.add_column("Field")
        cert_table.add_column("Value")
        cert_table.add_row("Common Name", certificate.get("common_name") or "-")
        cert_table.add_row("Issuer", certificate.get("issuer") or "-")
        cert_table.add_row("SAN", ", ".join(certificate.get("san", [])) or "-")
        cert_table.add_row("Valid Until", certificate.get("valid_until") or "-")
        console.print(cert_table)

    cdn = threat_intel_report.get("cdn", {})
    if cdn.get("detected"):
        cdn_table = Table(title="CDN Detection")
        cdn_table.add_column("Field")
        cdn_table.add_column("Value")
        cdn_table.add_row("Providers", ", ".join(cdn.get("providers", [])) or "-")
        cdn_table.add_row("Confidence", f"{cdn.get('confidence', 0.0):.2f}")
        console.print(cdn_table)

    passive_subdomains = threat_intel_report.get("domain", {}).get("passive_subdomains", [])
    if passive_subdomains:
        subdomain_table = Table(title="Passive Subdomains")
        subdomain_table.add_column("Hostname")
        subdomain_table.add_column("Source")
        subdomain_table.add_column("Confidence")
        for entry in passive_subdomains:
            subdomain_table.add_row(
                entry.get("hostname", "-"), entry.get("source", "-"), f"{entry.get('confidence', 0.0):.2f}"
            )
        console.print(subdomain_table)


def _print_passive_recon_tables(passive_recon_report: dict[str, Any]) -> None:
    if not passive_recon_report:
        return

    summary = passive_recon_report.get("summary", {})
    summary_table = Table(title="Passive Recon Summary")
    summary_table.add_column("Field")
    summary_table.add_column("Value")
    summary_table.add_row("Total Assets", str(summary.get("total_assets", 0)))
    summary_table.add_row("Domains", str(summary.get("domains", 0)))
    summary_table.add_row("Subdomains", str(summary.get("subdomains", 0)))
    summary_table.add_row("IPs", str(summary.get("ips", 0)))
    summary_table.add_row("ASNs", str(summary.get("asns", 0)))
    summary_table.add_row("Certificates", str(summary.get("certificates", 0)))
    summary_table.add_row("Organizations", str(summary.get("organizations", 0)))
    summary_table.add_row("In Scope", str(summary.get("in_scope", 0)))
    summary_table.add_row("Out of Scope", str(summary.get("out_of_scope", 0)))
    console.print(summary_table)

    assets = passive_recon_report.get("assets", {})
    subdomains = assets.get("subdomains", [])
    if subdomains:
        subdomain_table = Table(title="Passive Recon Assets - Subdomains")
        subdomain_table.add_column("Hostname")
        subdomain_table.add_column("Scope")
        subdomain_table.add_column("Confidence")
        subdomain_table.add_column("Sources")
        for asset in subdomains:
            subdomain_table.add_row(
                asset.get("value", "-"),
                asset.get("scope", "-"),
                asset.get("confidence_label", "-"),
                ", ".join(asset.get("sources", [])) or "-",
            )
        console.print(subdomain_table)


def _print_security_posture(security_posture: dict[str, Any]) -> None:
    """Ders 34 item 2/9: the headline Security Posture score/grade plus its per-factor
    breakdown, so a CLI user sees *why* the score is what it is without opening the
    JSON/HTML report."""
    posture = security_posture.get("security_posture", {})
    grade_style = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "red"}.get(
        posture.get("grade"), "white"
    )

    table = Table(title="Security Posture")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Score", f"{posture.get('score')}/100")
    table.add_row("Grade", f"[{grade_style}]{posture.get('grade', '-')}[/{grade_style}]")
    table.add_row("Risk", str(posture.get("risk")))
    table.add_row("Trend", str(posture.get("trend")))
    table.add_row("Decision Priority", str(posture.get("decision_priority")))
    for factor in security_posture.get("breakdown", []):
        table.add_row(factor["label"], f"{factor['points']}/{factor['max_points']}")
    console.print(table)


def _print_risk_trend(historical: dict[str, Any]) -> None:
    """Ders 32 items 2/8: prints the previous->current risk delta once a target has at
    least two recorded scans. Silently does nothing on a target's first-ever scan -
    there's no trend to show yet, and pretending otherwise would be misleading."""
    trend = historical.get("risk_trend", {})
    trend_style = {"IMPROVING": "green", "DEGRADING": "red", "STABLE": "yellow"}.get(
        trend.get("trend"), "white"
    )

    table = Table(title="Risk Trend")
    table.add_column("Field")
    table.add_column("Value")
    table.add_row("Previous Risk", str(trend.get("previous_score")))
    table.add_row("Current Risk", str(trend.get("current_score")))
    table.add_row("Delta", f"{trend.get('delta'):+d}" if trend.get("delta") is not None else "-")
    table.add_row("Trend", f"[{trend_style}]{trend.get('trend', '-')}[/{trend_style}]")
    table.add_row("New Findings", str(historical.get("new_findings_count", 0)))
    table.add_row("Resolved Findings", str(historical.get("resolved_findings_count", 0)))
    table.add_row("Persistent Findings", str(historical.get("persistent_findings_count", 0)))
    console.print(table)


def _scan_multi_target(
    jobs: list[ScanJob],
    *,
    scan_id: str,
    rejected: list[dict[str, Any]],
    orchestrator: ScanOrchestrator,
    config: AppConfig,
    parsed_ports: Optional[list[int]],
    port_range: Optional[str],
    report_dir: Path,
    resolved_html: bool,
    resolved_pdf: bool,
    resolved_json: bool,
    all_reports: bool,
    output_format: str,
    output_file: Optional[Path],
    only_plugins: Optional[list[str]] = None,
    disabled_plugins: Optional[list[str]] = None,
) -> None:
    parallel_cfg = config.scan.parallel
    mode = "parallel" if parallel_cfg.enabled else "sequential"
    workers = parallel_cfg.max_workers if parallel_cfg.enabled else 1
    retry_attempts = parallel_cfg.retry.max_attempts if parallel_cfg.retry.enabled else 1

    console.print(
        f"[dim]Scan ID: {scan_id} | {len(jobs)} targets ({len(rejected)} rejected) | "
        f"mode={mode} workers={workers} "
        f"job_timeout={parallel_cfg.timeout or 'none'}s job_retries={retry_attempts}[/dim]"
    )

    shared_plugin_manager = _build_plugin_manager(config, only_plugins or [], disabled_plugins or [])

    def _scan_one(target: Target) -> dict[str, Any]:
        return Scanner(config, plugin_manager=shared_plugin_manager).scan(
            target.url, ports=parsed_ports, port_range=port_range
        )

    status_icon = {
        ScanJobStatus.COMPLETED: "[green]✓[/green]",
        ScanJobStatus.TIMEOUT: "[yellow]⚠[/yellow]",
        ScanJobStatus.FAILED: "[red]✗[/red]",
        ScanJobStatus.CANCELLED: "[red]✗[/red]",
    }

    def _on_job_complete(job: ScanJob) -> None:
        icon = status_icon.get(job.status, "?")
        suffix = "" if job.status == ScanJobStatus.COMPLETED else f" {job.status.value}"
        console.print(f"{icon} {job.target.host}{suffix}")

    worker = Worker(scan_fn=_scan_one, timeout=parallel_cfg.timeout)
    retry_manager = RetryManager(
        worker=worker, max_attempts=retry_attempts, enabled=parallel_cfg.retry.enabled
    )
    executor = ParallelExecutor(
        retry_manager=retry_manager,
        max_workers=workers,
        console=console,
        on_job_complete=_on_job_complete,
    )
    executor.run(jobs)

    history_manager = HistoryManager()
    posture_aggregator = PostureAggregator()
    posture_entries: list[dict[str, Any]] = []
    written_reports = 0
    for job in jobs:
        if not job.result:
            continue
        label = job.target.host
        history_manager.record(target=label, scan_result=job.result, scan_id=job.job_id)
        historical = history_manager.compare(label)
        report_payload = build_report(
            job.result, historical=historical, lifecycles=history_manager.get_lifecycles(label)
        )

        posture = report_payload["security_posture"]["security_posture"]
        posture_aggregator.record_snapshot(
            scan_id=job.job_id, target=label, score=posture["score"], grade=posture["grade"]
        )
        posture_entries.append({"target": label, **posture})

        if shared_plugin_manager is not None:
            shared_plugin_manager.run_hook("on_before_report", {"target": label})

        if all_reports or resolved_json:
            save_json_report(report_payload, report_dir / f"{label}.json")
            written_reports += 1
        if all_reports or resolved_html:
            save_html_report(report_payload, report_dir / f"{label}.html")
            written_reports += 1
        if all_reports or resolved_pdf:
            save_pdf_report(report_payload, report_dir / f"{label}.pdf")
            written_reports += 1

        if shared_plugin_manager is not None:
            shared_plugin_manager.run_hook("on_after_report", {"target": label})

    report = orchestrator.build_report(scan_id, jobs, rejected, mode=mode, workers=workers)
    report["security_posture"] = posture_aggregator.aggregate_scores(posture_entries)
    console.print(
        f"[dim]Overall Security Posture: {report['security_posture']['overall']['score']}/100 "
        f"({report['security_posture']['overall']['grade']})[/dim]"
    )

    summary_path = report_dir / "summary.json"
    _write_json(summary_path, report)
    console.print(f"[green]Summary written to {summary_path}[/green]")

    if output_format == "json":
        if output_file:
            _write_json(output_file, report)
            console.print(f"[green]JSON summary saved to {output_file}[/green]")
        else:
            console.print_json(json.dumps(report, ensure_ascii=False))
        return

    result_table = Table(title=f"Multi-Target Results (Scan ID: {scan_id})")
    result_table.add_column("Host")
    result_table.add_column("Status")
    result_table.add_column("Risk")
    result_table.add_column("Attempts")
    result_table.add_column("Duration (s)")
    status_styles = {"COMPLETED": "green", "TIMEOUT": "yellow"}
    for entry in report["targets"]:
        status_style = status_styles.get(entry["status"], "red")
        result_table.add_row(
            entry["host"],
            f"[{status_style}]{entry['status']}[/{status_style}]",
            entry.get("risk") or "-",
            str(entry["attempts"]),
            str(entry["duration"]),
        )
    console.print(result_table)

    if rejected:
        rejected_table = Table(title="Rejected Targets")
        rejected_table.add_column("Target")
        rejected_table.add_column("Status")
        rejected_table.add_column("Reason")
        for entry in rejected:
            rejected_table.add_row(entry["target"], entry["status"], entry["reason"] or "-")
        console.print(rejected_table)

    summary = report["scan"]
    summary_table = Table(title="Scan Summary")
    summary_table.add_column("Metric")
    summary_table.add_column("Value")
    summary_table.add_row("Mode", f"{summary['mode']} ({summary['workers']} workers)")
    summary_table.add_row("Targets Scanned", str(summary["total_targets"]))
    summary_table.add_row("Completed", str(summary["completed"]))
    summary_table.add_row("Timeout", str(summary["timeout"]))
    summary_table.add_row("Failed", str(summary["failed"]))
    summary_table.add_row("Rejected", str(summary["rejected"]))
    summary_table.add_row("Overall Risk", summary["overall_risk"])
    for level, count in summary["risk_counts"].items():
        summary_table.add_row(level, str(count))
    console.print(summary_table)

    if written_reports:
        console.print(f"[green]Per-target reports written to {report_dir.resolve()}[/green]")


@app.command()
def version() -> None:
    show_banner()


plugins_app = typer.Typer(help="Manage CyberRecon plugins (Ders 35 item 15).")
app.add_typer(plugins_app, name="plugins")


@plugins_app.command("list")
def plugins_list() -> None:
    """Ders 35 item 5's "Registered Plugins" listing - every discovered plugin, its
    version, category, and current enabled/disabled state."""
    show_banner()
    manager = PluginManager()
    manager.load_plugins()
    table = Table(title="CyberRecon Plugins")
    table.add_column("Name")
    table.add_column("Version")
    table.add_column("Category")
    table.add_column("Status")
    for plugin in manager.list_plugins():
        icon = "[green]✓[/green]" if plugin["enabled"] else "[red]✗[/red]"
        table.add_row(plugin["name"], plugin["version"], plugin["category"], f"{icon} {plugin['status']}")
    console.print(table)


@plugins_app.command("info")
def plugins_info(name: str) -> None:
    """Ders 35 item 15's `plugins info <name>` - full metadata for one plugin."""
    show_banner()
    manager = PluginManager()
    manager.load_plugins()
    metadata = manager.info(name)
    if metadata is None:
        console.print(f"[red]Plugin not found: {name}[/red]")
        raise typer.Exit(code=1)

    table = Table(title=f"Plugin: {metadata['name']}")
    table.add_column("Field")
    table.add_column("Value")
    for field_name in ("version", "description", "author", "category", "status", "enabled"):
        table.add_row(field_name, str(metadata.get(field_name)))
    table.add_row("permissions", ", ".join(f"{k}={v}" for k, v in metadata.get("permissions", {}).items()))
    console.print(table)


@plugins_app.command("enable")
def plugins_enable(name: str) -> None:
    show_banner()
    manager = PluginManager()
    manager.load_plugins()
    if manager.enable_plugin(name):
        console.print(f"[green]Enabled plugin {name}[/green]")
    else:
        console.print(f"[red]Plugin not found: {name}[/red]")
        raise typer.Exit(code=1)


@plugins_app.command("disable")
def plugins_disable(name: str) -> None:
    show_banner()
    manager = PluginManager()
    manager.load_plugins()
    if manager.disable_plugin(name):
        console.print(f"[yellow]Disabled plugin {name}[/yellow]")
    else:
        console.print(f"[red]Plugin not found: {name}[/red]")
        raise typer.Exit(code=1)


@plugins_app.command("validate")
def plugins_validate(name: str) -> None:
    """Ders 36 item 17/18 - run the pre-registration validation pipeline (metadata,
    BasePlugin compatibility, required methods, SDK version) against one plugin, without
    needing a full scan to find out it's broken."""
    show_banner()
    manager = PluginManager()
    result = manager.validate_plugin(name)
    if result["valid"]:
        console.print(f"[green]{result['name']} is valid[/green]")
        return
    console.print(f"[red]{result['name']} is invalid:[/red]")
    for reason in result["errors"]:
        console.print(f"  - {reason}")
    raise typer.Exit(code=1)


@plugins_app.command("run")
def plugins_run(
    name: str,
    target: str = typer.Option(..., "--target", help="Target to pass into the plugin's PluginContext."),
) -> None:
    """Ders 36 item 17 - run a single plugin standalone against a target, without a full
    scan. `shared_results`/`headers`/`ports` stay empty (there's no scan behind this), so
    a plugin that only reads its own analysis logic still works; one that expects real
    scan data will simply see empty inputs."""
    show_banner()
    manager = PluginManager()
    manager.load_plugins()
    manager.plugins = [plugin for plugin in manager.plugins if plugin.name.lower() == name.lower()]
    if not manager.plugins:
        console.print(f"[red]Plugin not found: {name}[/red]")
        raise typer.Exit(code=1)

    results = manager.run_plugins(PluginContext(target=target))
    for result in results:
        console.print_json(json.dumps(result, ensure_ascii=False))


def _make_report_filename(target: str) -> str:
    parsed = urllib.parse.urlparse(target)
    base = parsed.netloc or parsed.path or target
    sanitized = re.sub(r"[^A-Za-z0-9_.-]", "_", base)
    return sanitized.strip("._-") or "cyberrecon_report"


def _next_scan_number(report_dir: Path) -> int:
    """Ders 37 item 3/15's `scan_001.json`/`scan_001.html`/`scan_001.pdf` naming - the
    next unused number across every format already in `report_dir`, so `--format all`
    followed later by `--format pdf` doesn't silently overwrite an earlier scan_001.json."""
    numbers = []
    for pattern in ("scan_*.json", "scan_*.html", "scan_*.pdf"):
        for path in report_dir.glob(pattern):
            try:
                numbers.append(int(path.stem.split("_")[1]))
            except (IndexError, ValueError):
                continue
    return max(numbers, default=0) + 1


REPORT_RENDERERS = {"json": JSONRenderer, "html": HTMLRenderer, "pdf": PDFRenderer}


@app.command("report")
def generate_report(
    target: str,
    format: str = typer.Option(
        "json", "--format", help="Output format: json, html, pdf, or all (Ders 37 item 21)."
    ),
    report_dir: Path = typer.Option(Path("reports"), help="Directory to save the generated report(s)."),
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 80,443,8080."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
) -> None:
    """Ders 37's Professional Reporting Engine - runs a scan, builds the unified Report
    Model (metadata/executive summary/security posture/findings/correlations/attack
    surface/historical analysis/MITRE+OWASP mapping/recommendations/plugin results), and
    renders it through one or more of JSONRenderer/HTMLRenderer/PDFRenderer. Distinct
    from `scan`'s own --json-report/--html/--pdf flags, which still produce the deeper
    per-module technical dump (reporting.build_report's full dict) into --report-dir
    (default "output/") - this command's output is the compact, presentation-ready
    assessment report, saved into its own "reports/" directory by default."""
    show_banner()

    formats = list(REPORT_RENDERERS) if format == "all" else [format]
    unknown = [fmt for fmt in formats if fmt not in REPORT_RENDERERS]
    if unknown:
        console.print(f"[red]Unknown format(s): {', '.join(unknown)}. Use json, html, pdf, or all.[/red]")
        raise typer.Exit(code=1)

    config = load_config()
    set_level(config.logging.level)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare([target])
    if not jobs:
        reason = rejected[0]["reason"] if rejected else "invalid target"
        console.print(f"[red]Cannot report on {target!r}: {reason}[/red]")
        raise typer.Exit(code=1)
    job_target = jobs[0].target

    scanner = Scanner(config)
    result = scanner.scan(
        job_target.url,
        ports=_parse_ports(ports) if ports else None,
        port_range=port_range or None,
        scan_id=scan_id,
    )

    history_manager = HistoryManager()
    history_manager.record(target=job_target.host, scan_result=result, scan_id=scan_id)
    historical = history_manager.compare(job_target.host)

    context = ReportContext(
        scan_result=result, historical=historical, lifecycles=history_manager.get_lifecycles(job_target.host)
    )
    model = Report.from_scan_report(context.build())

    report_dir.mkdir(parents=True, exist_ok=True)
    base_name = f"scan_{_next_scan_number(report_dir):03d}"

    console.print("Generating reports...\n")
    written_paths: list[Path] = []
    for fmt in formats:
        renderer = REPORT_RENDERERS[fmt]()
        output_path = report_dir / f"{base_name}.{renderer.extension}"
        renderer.save(model, output_path)
        console.print(f"[green]✓[/green] {fmt.upper()}")
        written_paths.append(output_path)

    console.print("\nReports generated:")
    for path in written_paths:
        console.print(str(path))
    console.print(f"\n[dim]Integrity hash (sha256): {model.integrity_hash}[/dim]")


@app.command("attack-surface")
def attack_surface_command(
    targets: list[str] = typer.Argument(
        ...,
        help="One or more targets (hostname/URL), and/or paths to .txt or .csv target list files "
        "(Ders 38 item 20's multi-target attack surface).",
    ),
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
) -> None:
    """Ders 38's Attack Surface Intelligence - runs a scan and reports the discovered
    domain/subdomain/IP/port/service/web-app inventory, its exposure breakdown, and the
    highest-risk assets. Purely reporting on what a scan already found: CyberRecon never
    attacks the surface it maps."""
    show_banner()

    config = load_config()
    set_level(config.logging.level)

    target_strings = load_targets(targets) or list(config.scan.default_targets)
    if not target_strings:
        console.print("[red]No valid targets found.[/red]")
        raise typer.Exit(code=1)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare(target_strings)
    for entry in rejected:
        console.print(f"[yellow]Skipping {entry['target']!r}: {entry['reason']}[/yellow]")
    if not jobs:
        console.print("[red]No valid, in-scope targets to assess.[/red]")
        raise typer.Exit(code=1)

    engine = AttackSurfaceEngine()
    parsed_ports = _parse_ports(ports) if ports else None
    surfaces = []
    for job in jobs:
        result = Scanner(config).scan(
            job.target.url, ports=parsed_ports, port_range=port_range or None, scan_id=scan_id
        )
        surface = engine.build(target=job.target.host, graph=result.get("graph", {}), record_trend=True)
        surfaces.append(surface)
        _print_attack_surface(surface)

    if len(surfaces) > 1:
        aggregate = engine.aggregate_multi_target(surfaces)
        console.print(
            f"[bold]Total Attack Surface: {aggregate['overall']['total_assets']} assets across "
            f"{aggregate['overall']['targets_scanned']} targets[/bold]"
        )


def _print_attack_surface(surface: Any) -> None:
    console.print(f"\n[bold]Target:[/bold] {surface.target}\n")

    asset_table = Table(title="Assets")
    asset_table.add_column("Type")
    asset_table.add_column("Count")
    for label, key in (
        ("Domains", "domains"),
        ("Subdomains", "subdomains"),
        ("IPs", "ips"),
        ("Ports", "ports"),
        ("Services", "services"),
        ("Web Apps", "web_apps"),
        ("APIs", "apis"),
        ("Endpoints", "endpoints"),
        ("Technologies", "technologies"),
    ):
        asset_table.add_row(label, str(surface.summary.get(key, 0)))
    console.print(asset_table)

    exposure_table = Table(title="Exposure")
    exposure_table.add_column("Level")
    exposure_table.add_column("Count")
    for label in ("high", "medium", "low"):
        exposure_table.add_row(label.capitalize(), str(surface.exposure_summary.get(label, 0)))
    console.print(exposure_table)

    if surface.top_risky_assets:
        risky_table = Table(title="Top Risky Assets")
        risky_table.add_column("#")
        risky_table.add_column("Asset")
        risky_table.add_column("Risk")
        risky_table.add_column("Level")
        for index, asset in enumerate(surface.top_risky_assets, start=1):
            risky_table.add_row(str(index), asset["value"], str(asset["risk_score"]), asset["risk_level"])
        console.print(risky_table)

    if surface.shadow_assets:
        console.print(f"[yellow]Potential Shadow Assets:[/yellow] {', '.join(surface.shadow_assets)}")

    if surface.trend.get("available"):
        sign = "+" if surface.trend["delta"] >= 0 else ""
        console.print(
            f"[dim]Attack Surface {surface.trend['trend'].title()}: {sign}{surface.trend['percent']}% "
            f"({surface.trend['previous']} -> {surface.trend['current']})[/dim]"
        )


@app.command("vulnerabilities")
def vulnerabilities_command(
    target: str = typer.Argument(
        ...,
        help="Target to assess, or the literal 'update' to refresh the local CVE cache " "(Ders 39 item 25).",
    ),
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
    offline: bool = typer.Option(
        False,
        "--offline",
        help="Never touch the network - use only the local CVE cache/seed data (Ders 39 item 14).",
    ),
) -> None:
    """Ders 39's Vulnerability Intelligence - correlates each discovered technology/
    service and its detected version against known CVEs. Every result is a Potential
    Match (item 17): CyberRecon never runs or confirms an exploit to prove one."""
    show_banner()

    if target.strip().lower() == "update":
        _update_vulnerability_cache()
        return

    config = load_config()
    set_level(config.logging.level)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare([target])
    if not jobs:
        reason = rejected[0]["reason"] if rejected else "invalid target"
        console.print(f"[red]Cannot assess {target!r}: {reason}[/red]")
        raise typer.Exit(code=1)
    job_target = jobs[0].target

    result = Scanner(config).scan(
        job_target.url,
        ports=_parse_ports(ports) if ports else None,
        port_range=port_range or None,
        scan_id=scan_id,
    )

    attack_surface = AttackSurfaceEngine().build(target=job_target.host, graph=result.get("graph", {}))
    matches = VulnerabilityEngine().correlate_from_scan(attack_surface, result, offline=offline)

    console.print(f"\n[bold]Target:[/bold] {job_target.host}\n")

    if not matches:
        console.print("[green]No potential CVE matches found for the detected technologies/services.[/green]")
        return

    table = Table(title="Potential Matches")
    table.add_column("Severity")
    table.add_column("CVE")
    table.add_column("CVSS")
    table.add_column("Confidence")
    table.add_column("Asset")
    for match in matches:
        table.add_row(
            match.vulnerability.severity,
            match.vulnerability.cve_id,
            f"{match.vulnerability.cvss_score:.1f}",
            match.confidence_label,
            match.asset,
        )
    console.print(table)
    console.print(f"\n[bold]Total: {len(matches)}[/bold]")


def _update_vulnerability_cache() -> None:
    """Ders 39 item 25 - refreshes the local CVE cache for every configured product
    (config/vulnerability.yaml's `update.products`), independent of any target being
    scanned. NVD/Validate/Normalize/Cache (item 25's flow) - `build_source()` already
    validates and normalizes every record before it ever reaches the cache."""
    config = load_vulnerability_config()
    products = config.get("update", {}).get("products", [])
    if not products:
        console.print("[yellow]No products configured under vulnerability.update.products.[/yellow]")
        return

    source = build_source(config)
    cache_config = config.get("cache", {})
    cache = VulnerabilityCache(
        path=Path(cache_config["path"]) if cache_config.get("path") else None,
        ttl_days=cache_config.get("ttl_days", 7),
    )

    console.print("[dim]Updating local CVE cache...[/dim]")
    for product in products:
        vulnerabilities = source.fetch(product)
        if vulnerabilities:
            cache.put(product, vulnerabilities)
        console.print(f"  {product}: {len(vulnerabilities)} record(s)")
    console.print("[green]CVE cache updated.[/green]")


@app.command("secrets")
def secrets_command(
    target: str,
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
) -> None:
    """Ders 40's Credential & Secret Intelligence - runs a scan and reports every
    potential secret CyberRecon's own secret_intelligence pipeline stage detected in the
    HTML/JavaScript/headers it fetched. Every value is masked (item 13) before it ever
    reaches this command, this process's logs, or the report - nothing here can print a
    raw credential."""
    show_banner()

    config = load_config()
    set_level(config.logging.level)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare([target])
    if not jobs:
        reason = rejected[0]["reason"] if rejected else "invalid target"
        console.print(f"[red]Cannot assess {target!r}: {reason}[/red]")
        raise typer.Exit(code=1)
    job_target = jobs[0].target

    result = Scanner(config).scan(
        job_target.url,
        ports=_parse_ports(ports) if ports else None,
        port_range=port_range or None,
        scan_id=scan_id,
    )

    attack_surface = AttackSurfaceEngine().build(target=job_target.host, graph=result.get("graph", {}))
    secret_intelligence = SecretIntelligenceEngine().correlate_risk(
        result.get("secret_intelligence", {}), attack_surface
    )
    secrets = secret_intelligence.get("secrets", [])

    console.print(f"\n[bold]Target:[/bold] {job_target.host}\n")

    if not secrets:
        console.print("[green]No potential secrets found in the collected evidence.[/green]")
        return

    severity_style = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}
    table = Table(title="Potential Secrets")
    table.add_column("Confidence")
    table.add_column("Type")
    table.add_column("Severity")
    table.add_column("Source")
    table.add_column("Location")
    for secret in sorted(secrets, key=lambda entry: entry["risk_score"], reverse=True):
        style = severity_style.get(secret["severity"], "white")
        table.add_row(
            secret["confidence_label"],
            secret["type"],
            f"[{style}]{secret['severity']}[/{style}]",
            secret["source"],
            secret["location"],
        )
    console.print(table)
    console.print(f"\n[bold]Total: {len(secrets)}[/bold]")

    credentials = secret_intelligence.get("credentials", [])
    if credentials:
        console.print(
            f"[yellow]Credential Pairs found: {len(credentials)}[/yellow] (username + secret together)"
        )

    duplicate_count = secret_intelligence.get("duplicate_count", 0)
    if duplicate_count:
        console.print(
            f"[dim]{duplicate_count} duplicate occurrence(s) folded into the candidates above.[/dim]"
        )


ctf_app = typer.Typer(help="CTF Progress & Evidence Intelligence (Ders 41).")
app.add_typer(ctf_app, name="ctf")

STAGE_ICON = {
    "COMPLETED": "[green]✓[/green]",
    "IN_PROGRESS": "[yellow]…[/yellow]",
    "NOT_STARTED": "[dim]○[/dim]",
}


def _progress_bar(percent: int, width: int = 20) -> str:
    filled = round(width * percent / 100)
    return "█" * filled + "░" * (width - filled)


def _latest_session(engine: CTFEngine):
    session_ids = engine.session_manager.list_sessions()
    sessions = [session for session in (engine.session_manager.load(sid) for sid in session_ids) if session]
    return max(sessions, key=lambda session: session.updated_at, default=None)


def _resolve_session(engine: CTFEngine, session_id: Optional[str]):
    if session_id:
        session = engine.session_manager.load(session_id)
        if session is None:
            console.print(f"[red]No CTF session found with id {session_id!r}.[/red]")
            raise typer.Exit(code=1)
        return session
    session = _latest_session(engine)
    if session is None:
        console.print("[red]No CTF sessions found. Run 'ctf scan <target>' first.[/red]")
        raise typer.Exit(code=1)
    return session


def _print_ctf_dashboard(engine: CTFEngine, session) -> None:
    """Ders 41 item 26's CTF Dashboard."""
    console.print(Panel(f"Target: {session.target}\nSession: {session.id}", title="CyberRecon CTF Session"))

    progress = session.progress or {}
    percent = progress.get("percent", 0)
    console.print(f"\nProgress: {_progress_bar(percent)} {percent}%\n")

    stages = progress.get("stages", {})
    completed_lines = [
        f"{STAGE_ICON.get(status, '?')} {stage.replace('_', ' ').title()}"
        for stage, status in stages.items()
        if status == "COMPLETED"
    ]
    remaining_lines = [
        f"{STAGE_ICON.get(status, '?')} {stage.replace('_', ' ').title()}"
        for stage, status in stages.items()
        if status != "COMPLETED"
    ]
    if completed_lines:
        console.print("[bold]Completed:[/bold]")
        for line in completed_lines:
            console.print(f"  {line}")
    if remaining_lines:
        console.print("\n[bold]Remaining:[/bold]")
        for line in remaining_lines:
            console.print(f"  {line}")

    summary = engine.evidence_summary(session)
    console.print("\n[bold]Evidence Summary[/bold]")
    for label, key in (
        ("Ports", "ports"),
        ("Services", "services"),
        ("Technologies", "technologies"),
        ("Endpoints", "endpoints"),
        ("Secrets", "secrets"),
        ("Vulnerabilities", "vulnerabilities"),
        ("Flag Candidates", "flag_candidates"),
    ):
        console.print(f"  {label}: {summary.get(key, 0)}")

    risk = engine.risk_summary(session)
    console.print("\n[bold]Risk Summary[/bold]")
    for level in ("Critical", "High", "Medium", "Low"):
        console.print(f"  {level}: {risk.get(level, 0)}")


def _build_ctf_inputs(job_target, result: Dict[str, Any]):
    attack_surface = AttackSurfaceEngine().build(target=job_target.host, graph=result.get("graph", {}))
    secret_intelligence = SecretIntelligenceEngine().correlate_risk(
        result.get("secret_intelligence", {}), attack_surface
    )
    vulnerability_matches = VulnerabilityEngine().correlate_from_scan(attack_surface, result)
    flag_candidates = result.get("flag_detection", {}).get("flags", [])
    return (
        attack_surface,
        secret_intelligence,
        [match.to_dict() for match in vulnerability_matches],
        flag_candidates,
    )


def _run_ctf_scan(target: str, ports: str, port_range: str, session_id: Optional[str]) -> None:
    show_banner()
    config = load_config()
    set_level(config.logging.level)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare([target])
    if not jobs:
        reason = rejected[0]["reason"] if rejected else "invalid target"
        console.print(f"[red]Cannot assess {target!r}: {reason}[/red]")
        raise typer.Exit(code=1)
    job_target = jobs[0].target

    result = Scanner(config).scan(
        job_target.url,
        ports=_parse_ports(ports) if ports else None,
        port_range=port_range or None,
        scan_id=scan_id,
    )

    attack_surface, secret_intelligence, vulnerability_matches, flag_candidates = _build_ctf_inputs(
        job_target, result
    )

    engine = CTFEngine()
    session = engine.build_session(
        target=job_target.host,
        attack_surface=attack_surface,
        secret_intelligence=secret_intelligence,
        vulnerability_matches=vulnerability_matches,
        flag_candidates=flag_candidates,
        session_id=session_id,
        target_url=job_target.url,
    )
    _print_ctf_dashboard(engine, session)
    console.print(f"\n[dim]Session saved: {session.id}[/dim]")


@ctf_app.command("scan")
def ctf_scan(
    target: str,
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
) -> None:
    """Ders 41 - scans a target, builds/updates its CTF session, and prints the CTF
    Dashboard (item 26). A fresh session is created unless one already exists for this
    target - use 'ctf resume <id>' to continue an existing session explicitly."""
    _run_ctf_scan(target, ports, port_range, session_id=None)


@ctf_app.command("resume")
def ctf_resume(
    session_id: str,
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
) -> None:
    """Ders 41 item 25 - rescans a session's target and merges the fresh evidence into
    the existing session rather than starting over (item 25's "yesterday 66%, today
    continue")."""
    engine = CTFEngine()
    session = engine.session_manager.load(session_id)
    if session is None:
        console.print(f"[red]No CTF session found with id {session_id!r}.[/red]")
        raise typer.Exit(code=1)
    _run_ctf_scan(session.target_url or session.target, ports, port_range, session_id=session_id)


@ctf_app.command("chain")
def ctf_chain(
    session_id: Optional[str] = typer.Argument(
        None, help="Session id (defaults to the most recently updated one)."
    ),
) -> None:
    """Ders 41 item 29's Evidence Chain - "this evidence led to that one"."""
    show_banner()
    engine = CTFEngine()
    session = _resolve_session(engine, session_id)

    links = engine.chain_for(session)
    if not links:
        console.print("[green]No evidence chain yet - not enough related evidence recorded.[/green]")
        return

    evidence_by_id = {item.id: item for item in session.evidence}
    console.print(f"\n[bold]Evidence Chain[/bold] ({session.id})\n")
    printed = set()
    for link in links:
        source = evidence_by_id.get(link.source)
        if source and link.source not in printed:
            console.print(f"{source.id} {source.type} {source.description}")
            printed.add(link.source)
        console.print("   ↓")
        target_item = evidence_by_id.get(link.target)
        if target_item:
            console.print(f"{target_item.id} {target_item.type} {target_item.description}")
            printed.add(link.target)


@ctf_app.command("flags")
def ctf_flags(
    session_id: Optional[str] = typer.Argument(
        None, help="Session id (defaults to the most recently updated one)."
    ),
) -> None:
    """Ders 41 item 30's Flag Candidates - masked values only, never the flag itself."""
    show_banner()
    engine = CTFEngine()
    session = _resolve_session(engine, session_id)

    flag_evidence = [item for item in session.evidence if item.type == "FLAG"]
    if not flag_evidence:
        console.print("[green]No flag candidates found yet.[/green]")
        return

    table = Table(title="Flag Candidates")
    table.add_column("ID")
    table.add_column("Location")
    table.add_column("Confidence")
    table.add_column("Status")
    for item in flag_evidence:
        table.add_row(item.id, item.location, f"{item.confidence:.2f}", item.status)
    console.print(table)


evidence_app = typer.Typer(help="Manage CTF session evidence manually (item 19).")
ctf_app.add_typer(evidence_app, name="evidence")


@evidence_app.command("add")
def ctf_evidence_add(
    description: str = typer.Option(..., "--description", help="What was found."),
    type: str = typer.Option(..., "--type", help=f"Evidence type: one of {', '.join(EVIDENCE_TYPES)}."),
    session_id: Optional[str] = typer.Option(
        None, "--session", help="Session id (defaults to the most recently updated one)."
    ),
    location: str = typer.Option("manual", "--location", help="Where this was found."),
    confidence: float = typer.Option(1.0, "--confidence", help="0.0-1.0 confidence in this evidence."),
    tags: list[str] = typer.Option([], "--tag", help="Tag this evidence (repeatable), e.g. --tag high-risk."),
    note: Optional[str] = typer.Option(None, "--note", help="Optional free-text note (item 20)."),
) -> None:
    """Ders 41 item 19 - lets a user add their own Evidence (e.g. a privilege-escalation
    lead) so CyberRecon doubles as a real CTF notebook, not just an automated scanner."""
    show_banner()
    evidence_type = type.strip().upper()
    if evidence_type not in EVIDENCE_TYPES:
        console.print(f"[red]Unknown evidence type {type!r}. Use one of: {', '.join(EVIDENCE_TYPES)}[/red]")
        raise typer.Exit(code=1)

    engine = CTFEngine()
    session = _resolve_session(engine, session_id)
    item = engine.add_manual_evidence(
        session,
        evidence_type=evidence_type,
        description=description,
        location=location,
        confidence=confidence,
        tags=tags,
        notes=[note] if note else None,
    )
    console.print(f"[green]Added {item.id} ({item.type}) to session {session.id}.[/green]")


privilege_app = typer.Typer(help="Privilege Escalation Intelligence (Ders 42).")
app.add_typer(privilege_app, name="privilege")

PRIVILEGE_SEVERITY_STYLE = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}


@privilege_app.command("analyze")
def privilege_analyze(
    target: str = typer.Option(
        "local-system", "--target", help="Label for this analysis (e.g. a CTF box's IP/hostname)."
    ),
    platform: Optional[str] = typer.Option(
        None, "--platform", help="linux or windows (default: auto-detect from evidence, or the local OS)."
    ),
    evidence_path: Optional[Path] = typer.Option(
        None,
        "--evidence",
        help="Path to an evidence file or directory (item 25's offline mode). Default: safely "
        "read-only analyze the machine CyberRecon is running on right now.",
    ),
    session_id: Optional[str] = typer.Option(
        None, "--session", help="Attach these indicators to an existing CTF session (item 21/22)."
    ),
    output_format: str = typer.Option("table", "--format", help="table or json."),
    report: Optional[str] = typer.Option(
        None, "--report", help="Also render a report: json, html, pdf, or all (item 27/28)."
    ),
    report_dir: Path = typer.Option(Path("reports"), help="Directory to save the rendered report."),
) -> None:
    """Ders 42's Privilege Escalation Intelligence - flags configuration/permission
    issues that commonly enable privilege escalation. Safety boundary: this command never
    runs, escalates, or persists access on a real system; it only reads and reports."""
    show_banner()
    engine = PrivilegeEngine()

    if evidence_path is not None:
        if not evidence_path.exists():
            console.print(f"[red]Evidence path not found: {evidence_path}[/red]")
            raise typer.Exit(code=1)
        evidence = (
            engine.load_evidence_directory(evidence_path)
            if evidence_path.is_dir()
            else engine.load_evidence_file(evidence_path)
        )
    else:
        evidence = engine.collect_local(platform=platform.upper() if platform else None)

    resolved_platform = (platform.upper() if platform else None) or engine.detect_platform(evidence)
    indicators = engine.analyze(target, evidence, platform=resolved_platform)
    summary = engine.summary(indicators)
    current_user = evidence.get("current_user", "unknown")

    console.print(f"\n[bold]Platform:[/bold] {resolved_platform.title()}")
    console.print(f"[bold]User:[/bold] {current_user}\n")

    if not indicators:
        console.print("[green]No privilege escalation indicators found in the collected evidence.[/green]")
    else:
        table = Table(title="Indicators")
        table.add_column("Severity")
        table.add_column("Category")
        table.add_column("Title")
        table.add_column("Confidence")
        table.add_column("Risk")
        for indicator in indicators:
            style = PRIVILEGE_SEVERITY_STYLE.get(indicator.severity, "white")
            table.add_row(
                f"[{style}]{indicator.severity}[/{style}]",
                indicator.category,
                indicator.title,
                indicator.confidence_label,
                str(indicator.risk_score),
            )
        console.print(table)
        console.print(f"\n[bold]Total Indicators:[/bold] {summary['total']}")
        console.print(f"[bold]Risk:[/bold] {summary['overall_risk']}")

    if session_id:
        ctf_engine = CTFEngine()
        session = ctf_engine.session_manager.load(session_id)
        if session is None:
            console.print(f"[red]No CTF session found with id {session_id!r}.[/red]")
            raise typer.Exit(code=1)
        ctf_engine.build_session(
            session.target,
            session_id=session_id,
            privilege_indicators=[indicator.to_dict() for indicator in indicators],
        )
        console.print(f"\n[dim]Attached {len(indicators)} indicator(s) to session {session_id}.[/dim]")

    privilege_payload = {
        "platform": resolved_platform,
        "user": current_user,
        "summary": summary,
        "indicators": [indicator.to_dict() for indicator in indicators],
    }

    if output_format == "json":
        console.print_json(json.dumps({"privilege_analysis": privilege_payload}, ensure_ascii=False))

    if report:
        formats = list(REPORT_RENDERERS) if report == "all" else [report]
        unknown = [fmt for fmt in formats if fmt not in REPORT_RENDERERS]
        if unknown:
            console.print(f"[red]Unknown format(s): {', '.join(unknown)}. Use json, html, pdf, or all.[/red]")
            raise typer.Exit(code=1)

        minimal_report = {
            "target": target,
            "url": target,
            "http": {},
            "decision_engine": {},
            "security_posture": {},
            "privilege_analysis": privilege_payload,
        }
        model = Report.from_scan_report(minimal_report)
        report_dir.mkdir(parents=True, exist_ok=True)
        base_name = f"privilege_{_next_scan_number(report_dir):03d}"
        for fmt in formats:
            renderer = REPORT_RENDERERS[fmt]()
            output_path = report_dir / f"{base_name}.{renderer.extension}"
            renderer.save(model, output_path)
            console.print(f"[green]{fmt.upper()} report saved to {output_path}[/green]")


decision_app = typer.Typer(help="Decision Engine 2.0 - correlated scoring & recommendations (Ders 43).")
app.add_typer(decision_app, name="decision")

DECISION_PRIORITY_STYLE = {"CRITICAL": "red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim", "INFO": "dim"}


def _print_decision_dashboard(decisions: list) -> None:
    """Item 31's Decision Dashboard."""
    console.print(Panel("Top Priorities", title="CyberRecon Decision Engine"))
    if not decisions:
        console.print("[green]No decisions generated - nothing stood out to prioritize yet.[/green]")
        return

    table = Table()
    table.add_column("Priority")
    table.add_column("ID")
    table.add_column("Score")
    table.add_column("Category")
    table.add_column("Title")
    for decision in decisions:
        style = DECISION_PRIORITY_STYLE.get(decision.priority, "white")
        table.add_row(
            f"[{style}]{decision.priority}[/{style}]",
            decision.id,
            str(decision.score),
            decision.category,
            decision.title,
        )
    console.print(table)
    console.print(f"\n[bold]Total Decisions:[/bold] {len(decisions)}")


def _print_decision_explanation(decision) -> None:
    """Item 32's `decision explain` output."""
    style = DECISION_PRIORITY_STYLE.get(decision.priority, "white")
    console.print(f"\n[bold]Decision:[/bold] {decision.id}\n")
    console.print(f"[bold]Priority:[/bold] [{style}]{decision.priority}[/{style}]")
    console.print(f"[bold]Score:[/bold] {decision.score}\n")

    console.print("[bold]Why?[/bold]")
    for line in ExplanationEngine().why(decision.reasons):
        console.print(f"  {line}")

    if decision.evidence_ids:
        console.print(f"\n[bold]Evidence:[/bold] {', '.join(decision.evidence_ids)}")
    if decision.mitre_techniques:
        console.print(f"[bold]MITRE Techniques:[/bold] {', '.join(decision.mitre_techniques)}")
    console.print(f"\n[bold]Recommended:[/bold] {decision.next_action_detail}")


@decision_app.command("analyze")
def decision_analyze(
    target: str = typer.Argument(..., help="Target to assess."),
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
    privilege_evidence: Optional[Path] = typer.Option(
        None,
        "--privilege-evidence",
        help="Optional evidence file/directory (Ders 42 item 25) to also correlate privilege "
        "escalation indicators into the decision.",
    ),
    local_privilege: bool = typer.Option(
        False,
        "--local-privilege",
        help="Also safely read-only analyze this local machine for privilege escalation "
        "indicators (Ders 42) - off by default, opt in explicitly.",
    ),
    session_id: Optional[str] = typer.Option(
        None, "--session", help="Fold in an existing CTF session's progress (Ders 41 item 28)."
    ),
    output_format: str = typer.Option("table", "--format", help="table or json."),
    report: Optional[str] = typer.Option(
        None, "--report", help="Also render a report: json, html, pdf, or all."
    ),
    report_dir: Path = typer.Option(Path("reports"), help="Directory to save the rendered report."),
) -> None:
    """Ders 43's Decision Engine 2.0 - correlates vulnerabilities/secrets/privilege
    indicators found on the same asset into prioritized, explainable recommendations.
    Every `next_action` is a safe analysis step (item 20): CyberRecon never exploits
    anything it decides to prioritize."""
    show_banner()
    config = load_config()
    set_level(config.logging.level)

    orchestrator = ScanOrchestrator()
    scan_id, jobs, rejected = orchestrator.prepare([target])
    if not jobs:
        reason = rejected[0]["reason"] if rejected else "invalid target"
        console.print(f"[red]Cannot assess {target!r}: {reason}[/red]")
        raise typer.Exit(code=1)
    job_target = jobs[0].target

    result = Scanner(config).scan(
        job_target.url,
        ports=_parse_ports(ports) if ports else None,
        port_range=port_range or None,
        scan_id=scan_id,
    )

    attack_surface = AttackSurfaceEngine().build(target=job_target.host, graph=result.get("graph", {}))
    vulnerability_matches = VulnerabilityEngine().correlate_from_scan(attack_surface, result)
    secret_intelligence = SecretIntelligenceEngine().correlate_risk(
        result.get("secret_intelligence", {}), attack_surface
    )
    secrets = [Secret.from_dict(entry) for entry in secret_intelligence.get("secrets", [])]
    flag_candidates = result.get("flag_detection", {}).get("flags", [])

    privilege_indicators = []
    if privilege_evidence is not None or local_privilege:
        privilege_engine = PrivilegeEngine()
        if privilege_evidence is not None:
            if not privilege_evidence.exists():
                console.print(f"[red]Evidence path not found: {privilege_evidence}[/red]")
                raise typer.Exit(code=1)
            raw_evidence = (
                privilege_engine.load_evidence_directory(privilege_evidence)
                if privilege_evidence.is_dir()
                else privilege_engine.load_evidence_file(privilege_evidence)
            )
        else:
            raw_evidence = privilege_engine.collect_local()
        resolved_platform = privilege_engine.detect_platform(raw_evidence)
        privilege_indicators = privilege_engine.analyze(
            job_target.host, raw_evidence, platform=resolved_platform, attack_surface=attack_surface
        )

    evidence_list = EvidenceManager().build(
        target=job_target.host,
        attack_surface=attack_surface,
        secret_intelligence=secret_intelligence,
        vulnerability_matches=[match.to_dict() for match in vulnerability_matches],
        flag_candidates=flag_candidates,
        privilege_indicators=[indicator.to_dict() for indicator in privilege_indicators] or None,
    )

    ctf_progress: Dict[str, Any] = {}
    if session_id:
        ctf_engine = CTFEngine()
        session = ctf_engine.session_manager.load(session_id)
        if session is None:
            console.print(f"[red]No CTF session found with id {session_id!r}.[/red]")
            raise typer.Exit(code=1)
        ctf_progress = session.progress or {}

    context = DecisionContext(
        target=job_target.host,
        assets=attack_surface.assets,
        evidence=evidence_list,
        vulnerabilities=vulnerability_matches,
        secrets=secrets,
        privilege_indicators=privilege_indicators,
        attack_surface=attack_surface,
        ctf_progress=ctf_progress,
    )
    decisions = DecisionEngine().analyze(context)
    save_decisions(job_target.host, decisions)

    console.print(f"\n[bold]Target:[/bold] {job_target.host}\n")
    _print_decision_dashboard(decisions)

    if output_format == "json":
        console.print_json(
            json.dumps({"decisions": [decision.to_dict() for decision in decisions]}, ensure_ascii=False)
        )

    if report:
        formats = list(REPORT_RENDERERS) if report == "all" else [report]
        unknown = [fmt for fmt in formats if fmt not in REPORT_RENDERERS]
        if unknown:
            console.print(f"[red]Unknown format(s): {', '.join(unknown)}. Use json, html, pdf, or all.[/red]")
            raise typer.Exit(code=1)

        minimal_report = {
            "target": job_target.host,
            "url": job_target.url,
            "http": {},
            "decision_engine": {},
            "security_posture": {},
            "decisions": {"items": [decision.to_dict() for decision in decisions]},
        }
        model = Report.from_scan_report(minimal_report)
        report_dir.mkdir(parents=True, exist_ok=True)
        base_name = f"decision_{_next_scan_number(report_dir):03d}"
        for fmt in formats:
            renderer = REPORT_RENDERERS[fmt]()
            output_path = report_dir / f"{base_name}.{renderer.extension}"
            renderer.save(model, output_path)
            console.print(f"[green]{fmt.upper()} report saved to {output_path}[/green]")


@decision_app.command("explain")
def decision_explain(
    decision_id: str = typer.Argument(..., help="Decision id, e.g. D-001."),
    target: str = typer.Option(..., "--target", help="Target whose last 'decision analyze' run to look up."),
) -> None:
    """Item 32 - explains exactly why a Decision got its priority/score."""
    show_banner()
    decisions = load_decisions(target)
    if not decisions:
        console.print(
            f"[red]No stored decisions for {target!r}. Run 'decision analyze {target}' first.[/red]"
        )
        raise typer.Exit(code=1)
    decision = next((item for item in decisions if item.id == decision_id), None)
    if decision is None:
        console.print(f"[red]No decision {decision_id!r} found for {target!r}.[/red]")
        raise typer.Exit(code=1)
    _print_decision_explanation(decision)


@decision_app.command("next")
def decision_next(
    target: str = typer.Option(..., "--target", help="Target whose last 'decision analyze' run to look up."),
    limit: int = typer.Option(5, help="How many recommendations to show."),
) -> None:
    """Item 33 - the short, ranked "what to look at next" list."""
    show_banner()
    decisions = load_decisions(target)
    if not decisions:
        console.print(
            f"[red]No stored decisions for {target!r}. Run 'decision analyze {target}' first.[/red]"
        )
        raise typer.Exit(code=1)

    console.print(Panel("Next Recommended Analysis", title="CyberRecon Decision Engine"))
    for index, line in enumerate(ActionPlanner().next_actions(decisions, limit=limit), start=1):
        console.print(f"{index}. {line}")


workflow_app = typer.Typer(help="Security Workflow & Orchestration Engine (Ders 44).")
app.add_typer(workflow_app, name="workflow")

WORKFLOW_STEP_ICON = {
    "COMPLETED": "[green]✓[/green]",
    "RUNNING": "[yellow]▶[/yellow]",
    "FAILED": "[red]✗[/red]",
    "SKIPPED": "[dim]○[/dim]",
    "CANCELLED": "[dim]✗[/dim]",
    "NOT_STARTED": "[dim]○[/dim]",
}


def _print_workflow_dashboard(state: WorkflowState) -> None:
    """Item 14's Terminal Dashboard."""
    console.print(
        Panel(f"Target: {state.target}\nWorkflow: {state.workflow_id}", title="CyberRecon Workflow")
    )

    summary = state.summary()
    total = summary["total_steps"] or 1
    percent = round(100 * summary["completed_steps"] / total)
    console.print(f"\nProgress: {_progress_bar(percent)} {percent}%\n")

    for step_state in state.steps.values():
        icon = WORKFLOW_STEP_ICON.get(step_state.status, "?")
        line = f"{icon} {step_state.name}"
        if step_state.status == "FAILED" and step_state.error:
            line += f" [red]({step_state.error})[/red]"
        elif step_state.status == "SKIPPED" and step_state.error:
            line += f" [dim]({step_state.error})[/dim]"
        console.print(line)


def _print_workflow_summary(state: WorkflowState) -> None:
    """Item 16's Workflow Summary."""
    summary = state.summary()
    console.print("\n[bold]Workflow Summary[/bold]")
    duration = f"{summary['duration_seconds']:.0f}s" if summary["duration_seconds"] is not None else "-"
    console.print(f"  Duration: {duration}")
    console.print(f"  Steps: {summary['total_steps']}")
    console.print(f"  Completed: {summary['completed_steps']}")
    console.print(f"  Failed: {summary['failed_steps']}")
    console.print(f"  Warnings: {summary['warnings']}")


def _resolve_workflow_target(manager: WorkflowManager, target: Optional[str]) -> str:
    if target:
        return target
    resolved = manager.latest_target()
    if resolved is None:
        console.print("[red]No workflow checkpoints found. Run 'workflow run <target>' first.[/red]")
        raise typer.Exit(code=1)
    return resolved


def _run_workflow(target: str, configuration: Dict[str, Any], output_format: str, resume: bool) -> None:
    show_banner()
    manager = WorkflowManager()
    try:
        state, context = manager.run(target, configuration=configuration, resume=resume)
    except WorkflowValidationError as error:
        console.print("[red]Workflow validation failed:[/red]")
        for issue in error.issues:
            console.print(f"  [{issue.severity}] {issue.check}: {issue.message}")
        raise typer.Exit(code=1)

    _print_workflow_dashboard(state)
    _print_workflow_summary(state)

    for fmt, path in context.reports.items():
        console.print(f"[green]{fmt.upper()} report saved to {path}[/green]")

    if output_format == "json":
        summary = state.summary()
        console.print_json(
            json.dumps(
                {
                    "workflow": {
                        "status": state.status,
                        "duration": summary["duration_seconds"],
                        "completed_steps": summary["completed_steps"],
                        "failed_steps": summary["failed_steps"],
                        "warnings": summary["warnings"],
                    }
                },
                ensure_ascii=False,
            )
        )

    if state.status == "FAILED":
        raise typer.Exit(code=1)
    if state.status == "CANCELLED":
        console.print(
            "[yellow]Workflow cancelled - partial state saved. Use 'workflow resume' to continue.[/yellow]"
        )
        raise typer.Exit(code=130)


@workflow_app.command("run")
def workflow_run(
    target: str = typer.Argument(..., help="Target to assess."),
    ports: str = typer.Option("", help="Comma-separated ports to scan, e.g. 22,80,443."),
    port_range: str = typer.Option("", help="Port range to scan, e.g. 1-100."),
    privilege_evidence: Optional[Path] = typer.Option(
        None,
        "--privilege-evidence",
        help="Optional evidence file/directory to also run Privilege Intelligence.",
    ),
    local_privilege: bool = typer.Option(
        False, "--local-privilege", help="Also safely read-only analyze this local machine (off by default)."
    ),
    offline: bool = typer.Option(
        True,
        "--offline/--online",
        help="Vulnerability correlation stays offline (local CVE cache only) by default.",
    ),
    report_formats: str = typer.Option("json", "--report-formats", help="Comma-separated: json,html,pdf."),
    report_dir: Path = typer.Option(Path("reports"), help="Directory to save the generated report(s)."),
    output_format: str = typer.Option("table", "--format", help="table or json."),
) -> None:
    """Ders 44's Workflow Engine - runs Recon -> Asset Discovery -> Technology
    Detection -> Web Enumeration -> Secret Intelligence -> Vulnerability Correlation ->
    Privilege Intelligence -> Decision Engine -> Report Generation as one orchestrated
    pipeline. Only ever runs safe analysis steps: no exploitation, no privilege
    escalation, no changes to the target."""
    configuration = {
        "ports": ports,
        "port_range": port_range,
        "privilege_evidence": str(privilege_evidence) if privilege_evidence else None,
        "local_privilege": local_privilege,
        "offline": offline,
        "report_formats": [item.strip() for item in report_formats.split(",") if item.strip()],
        "report_dir": str(report_dir),
    }
    _run_workflow(target, configuration, output_format, resume=False)


@workflow_app.command("resume")
def workflow_resume(
    target: Optional[str] = typer.Argument(
        None, help="Target to resume (defaults to the most recently run one)."
    ),
    output_format: str = typer.Option("table", "--format", help="table or json."),
) -> None:
    """Item 8 - resumes the last checkpointed run for this target. Recon is skipped
    (its already-collected scan result is reused) if it had already completed; every
    other step re-runs from the checkpointed data."""
    show_banner()
    manager = WorkflowManager()
    resolved_target = _resolve_workflow_target(manager, target)
    _run_workflow(resolved_target, {}, output_format, resume=True)


@workflow_app.command("status")
def workflow_status(
    target: Optional[str] = typer.Argument(
        None, help="Target to inspect (defaults to the most recently run one)."
    ),
    output_format: str = typer.Option("table", "--format", help="table or json."),
) -> None:
    """Item 13/14 - shows the last checkpointed run's dashboard without running
    anything."""
    show_banner()
    manager = WorkflowManager()
    resolved_target = _resolve_workflow_target(manager, target)
    state = manager.status(resolved_target)
    if state is None:
        console.print(f"[red]No workflow checkpoint found for {resolved_target!r}.[/red]")
        raise typer.Exit(code=1)

    _print_workflow_dashboard(state)
    _print_workflow_summary(state)
    if output_format == "json":
        console.print_json(json.dumps({"workflow": state.to_dict()}, ensure_ascii=False))


@workflow_app.command("cancel")
def workflow_cancel(
    target: Optional[str] = typer.Argument(
        None, help="Target to cancel (defaults to the most recently run one)."
    ),
) -> None:
    """Item 12/13 - requests cancellation of an in-flight `workflow run`, in this
    process or another one, via a checkpoint-directory sentinel file a running engine
    polls between steps."""
    show_banner()
    manager = WorkflowManager()
    resolved_target = _resolve_workflow_target(manager, target)
    if manager.request_cancel(resolved_target):
        console.print(f"[yellow]Cancellation requested for {resolved_target!r}.[/yellow]")
    else:
        console.print(f"[red]No workflow checkpoint found for {resolved_target!r}; nothing to cancel.[/red]")
        raise typer.Exit(code=1)


cluster_app = typer.Typer(help="Distributed Scan Engine - multi-worker cluster coordination (Ders 46).")
app.add_typer(cluster_app, name="cluster")

CLUSTER_STATE_PATH = Path("data") / "distributed" / "last_run.json"


def _save_cluster_snapshot(cluster: Dict[str, Any], result: Dict[str, Any]) -> None:
    CLUSTER_STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = {"cluster": cluster, "result": result}
    with CLUSTER_STATE_PATH.open("w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False, default=str)


def _print_cluster_dashboard(cluster: Dict[str, Any]) -> None:
    """Item 13/14's Cluster State dashboard."""
    console.print(Panel("CyberRecon Cluster", title="Distributed Scan Engine"))
    table = Table()
    table.add_column("Workers")
    table.add_column("Online")
    table.add_column("Offline")
    table.add_column("Tasks")
    table.add_column("Pending")
    table.add_column("Running")
    table.add_column("Completed")
    table.add_column("Failed")
    table.add_row(
        str(cluster.get("workers", 0)),
        f"[green]{cluster.get('online', 0)}[/green]",
        f"[red]{cluster.get('offline', 0)}[/red]" if cluster.get("offline") else "0",
        str(cluster.get("tasks", 0)),
        str(cluster.get("pending_tasks", 0)),
        str(cluster.get("running_tasks", 0)),
        str(cluster.get("completed_tasks", 0)),
        str(cluster.get("failed_tasks", 0)),
    )
    console.print(table)


@cluster_app.command("coordinator")
def cluster_coordinator(
    targets: list[str] = typer.Argument(..., help="One or more targets to scan across the cluster."),
    workers: int = typer.Option(
        0, "--workers", help="Worker node count (default: config/distributed.yaml's `workers`)."
    ),
    module: str = typer.Option("scan", help="Label recorded on each Task (informational today)."),
    timeout: float = typer.Option(300.0, "--timeout", help="Max seconds to wait for the whole cluster run."),
    output_format: str = typer.Option("table", "--format", help="table or json."),
) -> None:
    """Ders 46's Distributed Scan Engine - starts a Coordinator plus N in-process
    worker nodes (today's transport - see core/distributed/protocol.py; a real network
    transport is future work), submits every target as a Task, and dispatches/retries/
    aggregates until the whole cluster run completes. Only ever coordinates the existing
    safe scan pipeline: no exploitation, no privilege escalation."""
    show_banner()
    config = load_distributed_config()
    if not config.get("enabled", True):
        console.print("[red]Distributed scanning is disabled in config/distributed.yaml.[/red]")
        raise typer.Exit(code=1)

    worker_count = workers or config.get("workers", 4)
    max_concurrent = config.get("max_concurrent_tasks_per_worker", 1)
    heartbeat_interval = config.get("heartbeat", 10)
    app_config = load_config()

    def _scan_fn(target: Target) -> Dict[str, Any]:
        # A fresh Scanner per call (rather than one shared instance) so concurrent
        # worker threads never share Scanner's own mutable state.
        return Scanner(app_config).scan(target.url)

    coordinator = Coordinator(config=config)
    for index in range(worker_count):
        coordinator.register_worker(
            WorkerNode(
                scan_fn=_scan_fn,
                node_id=f"worker-{index + 1}",
                max_concurrent_tasks=max_concurrent,
                heartbeat_interval_seconds=heartbeat_interval,
            )
        )

    try:
        tasks, rejected = coordinator.submit(list(targets), module=module)
        for entry in rejected:
            console.print(f"[yellow]Skipping {entry['target']!r}: {entry['reason']}[/yellow]")
        if not tasks:
            console.print("[red]No valid targets to scan.[/red]")
            raise typer.Exit(code=1)

        console.print(f"\n[bold]Cluster:[/bold] {worker_count} worker(s), {len(tasks)} task(s)\n")
        result = coordinator.run_to_completion(timeout=timeout)
        cluster = coordinator.state().to_dict()
    finally:
        coordinator.shutdown()

    _print_cluster_dashboard(cluster)
    console.print(f"\n[bold]Completed:[/bold] {result['completed']}  [bold]Failed:[/bold] {result['failed']}")
    _save_cluster_snapshot(cluster, result)

    if output_format == "json":
        console.print_json(json.dumps({"cluster": cluster, "result": result}, ensure_ascii=False))

    if result["failed"] and not result["completed"]:
        raise typer.Exit(code=1)


@cluster_app.command("worker")
def cluster_worker() -> None:
    """Item 14's `cluster worker`. Standalone worker *processes* need a network
    transport between them and a separate coordinator process - that's explicit future
    work (item 20's "REST API tabanlı worker" / Docker / Kubernetes). Today's cluster is
    entirely in-process: `cluster coordinator <target> --workers N` already starts N
    worker threads itself."""
    show_banner()
    console.print(
        Panel(
            "Standalone worker processes need a network transport (REST/queue) to a "
            "separate coordinator process - that's planned future work (Ders 46 item 20).\n\n"
            "For now, run a full in-process cluster with:\n"
            "  cluster coordinator <target> [--workers N]\n"
            "which starts its own worker threads inside the same process.",
            title="Not Yet Available",
        )
    )


@cluster_app.command("status")
def cluster_status(output_format: str = typer.Option("table", "--format", help="table or json.")) -> None:
    """Item 13/17 - shows the last `cluster coordinator` run's final cluster state."""
    show_banner()
    if not CLUSTER_STATE_PATH.exists():
        console.print("[red]No cluster run recorded yet. Run 'cluster coordinator <target>' first.[/red]")
        raise typer.Exit(code=1)

    with CLUSTER_STATE_PATH.open("r", encoding="utf-8") as handle:
        payload = json.load(handle)

    _print_cluster_dashboard(payload.get("cluster", {}))
    result = payload.get("result", {})
    console.print(
        f"\n[bold]Completed:[/bold] {result.get('completed', 0)}  [bold]Failed:[/bold] {result.get('failed', 0)}"
    )

    if output_format == "json":
        console.print_json(json.dumps(payload, ensure_ascii=False))


@app.command()
def doctor() -> None:
    show_banner()
    console.print("[green]Everything looks good.[/green]")


@app.command()
def dashboard(
    host: str = typer.Option("127.0.0.1", help="Interface to bind the dashboard web server to."),
    port: int = typer.Option(8000, help="Port to serve the dashboard on."),
    reload: bool = typer.Option(False, help="Auto-reload on source changes (development only)."),
) -> None:
    """Launch the CyberRecon web dashboard (REST API + WebSocket live progress)."""
    show_banner()
    console.print(f"[dim]Starting dashboard on http://{host}:{port} (API docs at /docs)[/dim]")
    from dashboard.app import run as run_dashboard

    run_dashboard(host=host, port=port, reload=reload)


api_app = typer.Typer(help="REST API & Web Dashboard Backend (Ders 47).")
app.add_typer(api_app, name="api")


@api_app.command("start")
def api_start(
    host: Optional[str] = typer.Option(
        None, help="Interface to bind to (default: config/api.yaml's `api.host`)."
    ),
    port: Optional[int] = typer.Option(
        None, help="Port to serve on (default: config/api.yaml's `api.port`)."
    ),
    reload: bool = typer.Option(False, help="Auto-reload on source changes (development only)."),
) -> None:
    """Item 21's `python main.py api start` - the same FastAPI app the `dashboard`
    command launches (REST API + Web Dashboard UI are one process, item 22), just the
    API-first entry point a headless deployment would use, defaulting host/port from
    config/api.yaml instead of hardcoded flags."""
    show_banner()
    from dashboard.app import run as run_dashboard
    from dashboard.config import DEFAULT_HOST, DEFAULT_PORT, load_api_config

    config = load_api_config()
    resolved_host = host or config.get("api", {}).get("host", DEFAULT_HOST)
    resolved_port = port or config.get("api", {}).get("port", DEFAULT_PORT)
    console.print(
        f"[dim]Starting CyberRecon API on http://{resolved_host}:{resolved_port} (docs at /docs)[/dim]"
    )
    run_dashboard(host=resolved_host, port=resolved_port, reload=reload)
