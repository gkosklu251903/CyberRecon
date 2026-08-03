from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

from core.constants import DEFAULT_LOG_LEVEL, DEFAULT_THREADS, DEFAULT_TIMEOUT

CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"
DEFAULT_CONFIG_PATH = CONFIG_DIR / "config.yaml"
PROFILES_DIR = CONFIG_DIR / "profiles"
PASSIVE_RECON_CONFIG_PATH = CONFIG_DIR / "passive_recon.yaml"
SCAN_CONFIG_PATH = CONFIG_DIR / "scan.yaml"

DEFAULT_RETRIES = 1
DEFAULT_USER_AGENT = "CyberRecon/3.0"
LOG_LEVELS = {"DEBUG", "INFO", "WARNING", "ERROR"}

DEFAULT_TASK_THREADS = 10
DEFAULT_TASK_RETRIES = 3
DEFAULT_TASK_TIMEOUT = 60.0

ENV_MAP = {
    "CYBERRECON_THREADS": ("scanner", "threads"),
    "CYBERRECON_TIMEOUT": ("scanner", "timeout"),
    "CYBERRECON_LOG_LEVEL": ("logging", "level"),
}


@dataclass
class ScannerSettings:
    threads: int = DEFAULT_THREADS
    timeout: float = DEFAULT_TIMEOUT
    retries: int = DEFAULT_RETRIES
    user_agent: str = DEFAULT_USER_AGENT
    wordlist: Optional[str] = None


@dataclass
class ModulesSettings:
    ports: bool = True
    content: bool = True
    web_analysis: bool = True
    secret_discovery: bool = True
    secret_intelligence: bool = True
    api_discovery: bool = True
    tech_fingerprint: bool = True
    auth_session: bool = True
    threat_intel: bool = True


@dataclass
class ReportsSettings:
    html: bool = False
    json: bool = False
    pdf: bool = False


@dataclass
class PluginsSettings:
    enabled: bool = True


@dataclass
class LoggingSettings:
    level: str = DEFAULT_LOG_LEVEL


@dataclass
class PassiveReconSourcesSettings:
    dns: bool = True
    certificates: bool = True
    threat_intel: bool = True


@dataclass
class PassiveReconScopeSettings:
    allowed_domains: List[str] = field(default_factory=list)
    allow_subdomains: bool = True


@dataclass
class PassiveReconSettings:
    enabled: bool = True
    sources: PassiveReconSourcesSettings = field(default_factory=PassiveReconSourcesSettings)
    scope: PassiveReconScopeSettings = field(default_factory=PassiveReconScopeSettings)
    minimum_confidence: float = 0.60


@dataclass
class RetrySettings:
    enabled: bool = True
    max_attempts: int = DEFAULT_TASK_RETRIES


@dataclass
class ParallelSettings:
    """Ders 30's parallel scan engine settings - concurrency *across* targets. Distinct
    from ScannerSettings.threads/retries, which control concurrency *within* a single
    target's scan (port probing, content discovery)."""

    enabled: bool = True
    max_workers: int = DEFAULT_TASK_THREADS
    timeout: Optional[float] = DEFAULT_TASK_TIMEOUT
    retry: RetrySettings = field(default_factory=RetrySettings)


@dataclass
class ScanSettings:
    mode: str = "single"
    allowed_domains: List[str] = field(default_factory=list)
    allow_subdomains: bool = True
    default_targets: List[str] = field(default_factory=list)
    parallel: ParallelSettings = field(default_factory=ParallelSettings)


@dataclass
class AppConfig:
    scanner: ScannerSettings = field(default_factory=ScannerSettings)
    modules: ModulesSettings = field(default_factory=ModulesSettings)
    reports: ReportsSettings = field(default_factory=ReportsSettings)
    plugins: PluginsSettings = field(default_factory=PluginsSettings)
    logging: LoggingSettings = field(default_factory=LoggingSettings)
    passive_recon: PassiveReconSettings = field(default_factory=PassiveReconSettings)
    scan: ScanSettings = field(default_factory=ScanSettings)
    profile: Optional[str] = None
    warnings: List[str] = field(default_factory=list)


def available_profiles() -> List[str]:
    if not PROFILES_DIR.exists():
        return []
    return sorted(path.stem for path in PROFILES_DIR.glob("*.yaml"))


def _load_yaml(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return data or {}


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    merged = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = value
    return merged


def _set_path(data: Dict[str, Any], path: tuple, value: Any) -> None:
    cursor = data
    for key in path[:-1]:
        cursor = cursor.setdefault(key, {})
    cursor[path[-1]] = value


def _env_overrides(environ: Dict[str, str]) -> Dict[str, Any]:
    overrides: Dict[str, Any] = {}
    for env_name, path in ENV_MAP.items():
        if env_name in environ and environ[env_name] != "":
            _set_path(overrides, path, environ[env_name])
    return overrides


def _coerce(
    raw: Dict[str, Any],
    key: str,
    kind: type,
    default: Any,
    warnings: List[str],
    field_name: str,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
    allowed: Optional[set] = None,
) -> Any:
    if key not in raw or raw[key] is None:
        return default

    value = raw[key]
    try:
        if kind is bool:
            if isinstance(value, bool):
                result: Any = value
            elif isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"1", "true", "yes", "on"}:
                    result = True
                elif lowered in {"0", "false", "no", "off"}:
                    result = False
                else:
                    raise ValueError(lowered)
            else:
                result = bool(int(value))
        elif kind is int:
            result = int(value)
        elif kind is float:
            result = float(value)
        else:
            result = str(value)

        if minimum is not None and result < minimum:
            raise ValueError(result)
        if maximum is not None and result > maximum:
            raise ValueError(result)
        if allowed is not None and result not in allowed:
            raise ValueError(result)
        return result
    except (TypeError, ValueError):
        warnings.append(f"Invalid {field_name} value -> using default value ({default})")
        return default


def _coerce_string_list(raw: Dict[str, Any], key: str, warnings: List[str], field_name: str) -> List[str]:
    value = raw.get(key)
    if value is None:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    warnings.append(f"Invalid {field_name} value -> using default value ([])")
    return []


def _build_config(raw: Dict[str, Any], warnings: List[str], profile: Optional[str]) -> AppConfig:
    scanner_raw = raw.get("scanner") or {}
    modules_raw = raw.get("modules") or {}
    reports_raw = raw.get("reports") or {}
    plugins_raw = raw.get("plugins") or {}
    logging_raw = raw.get("logging") or {}
    passive_recon_raw = raw.get("passive_recon") or {}
    scan_raw = raw.get("scan") or {}

    scanner = ScannerSettings(
        threads=_coerce(
            scanner_raw, "threads", int, DEFAULT_THREADS, warnings, "threads", minimum=1, maximum=1000
        ),
        timeout=_coerce(
            scanner_raw, "timeout", float, DEFAULT_TIMEOUT, warnings, "timeout", minimum=0.1, maximum=300
        ),
        retries=_coerce(
            scanner_raw, "retries", int, DEFAULT_RETRIES, warnings, "retries", minimum=0, maximum=10
        ),
        user_agent=str(scanner_raw.get("user_agent") or DEFAULT_USER_AGENT),
        wordlist=scanner_raw.get("wordlist") or None,
    )

    modules = ModulesSettings(
        ports=_coerce(modules_raw, "ports", bool, True, warnings, "modules.ports"),
        content=_coerce(modules_raw, "content", bool, True, warnings, "modules.content"),
        web_analysis=_coerce(modules_raw, "web_analysis", bool, True, warnings, "modules.web_analysis"),
        secret_discovery=_coerce(
            modules_raw, "secret_discovery", bool, True, warnings, "modules.secret_discovery"
        ),
        secret_intelligence=_coerce(
            modules_raw, "secret_intelligence", bool, True, warnings, "modules.secret_intelligence"
        ),
        api_discovery=_coerce(modules_raw, "api_discovery", bool, True, warnings, "modules.api_discovery"),
        tech_fingerprint=_coerce(
            modules_raw, "tech_fingerprint", bool, True, warnings, "modules.tech_fingerprint"
        ),
        auth_session=_coerce(modules_raw, "auth_session", bool, True, warnings, "modules.auth_session"),
        threat_intel=_coerce(modules_raw, "threat_intel", bool, True, warnings, "modules.threat_intel"),
    )

    reports = ReportsSettings(
        html=_coerce(reports_raw, "html", bool, False, warnings, "reports.html"),
        json=_coerce(reports_raw, "json", bool, False, warnings, "reports.json"),
        pdf=_coerce(reports_raw, "pdf", bool, False, warnings, "reports.pdf"),
    )

    plugins = PluginsSettings(
        enabled=_coerce(plugins_raw, "enabled", bool, True, warnings, "plugins.enabled"),
    )

    logging_settings = LoggingSettings(
        level=str(
            _coerce(
                logging_raw,
                "level",
                str,
                DEFAULT_LOG_LEVEL,
                warnings,
                "logging.level",
                allowed=LOG_LEVELS,
            )
        ).upper(),
    )

    passive_recon_sources_raw = passive_recon_raw.get("sources") or {}
    passive_recon_scope_raw = passive_recon_raw.get("scope") or {}
    allowed_domains = _coerce_string_list(
        passive_recon_scope_raw, "allowed_domains", warnings, "passive_recon.scope.allowed_domains"
    )

    passive_recon = PassiveReconSettings(
        enabled=_coerce(passive_recon_raw, "enabled", bool, True, warnings, "passive_recon.enabled"),
        sources=PassiveReconSourcesSettings(
            dns=_coerce(passive_recon_sources_raw, "dns", bool, True, warnings, "passive_recon.sources.dns"),
            certificates=_coerce(
                passive_recon_sources_raw,
                "certificates",
                bool,
                True,
                warnings,
                "passive_recon.sources.certificates",
            ),
            threat_intel=_coerce(
                passive_recon_sources_raw,
                "threat_intel",
                bool,
                True,
                warnings,
                "passive_recon.sources.threat_intel",
            ),
        ),
        scope=PassiveReconScopeSettings(
            allowed_domains=allowed_domains,
            allow_subdomains=_coerce(
                passive_recon_scope_raw,
                "allow_subdomains",
                bool,
                True,
                warnings,
                "passive_recon.scope.allow_subdomains",
            ),
        ),
        minimum_confidence=_coerce(
            passive_recon_raw.get("confidence") or {},
            "minimum",
            float,
            0.60,
            warnings,
            "passive_recon.confidence.minimum",
            minimum=0.0,
            maximum=1.0,
        ),
    )

    scan_parallel_raw = scan_raw.get("parallel") or {}
    scan_retry_raw = scan_parallel_raw.get("retry") or {}

    scan = ScanSettings(
        mode=str(
            _coerce(scan_raw, "mode", str, "single", warnings, "scan.mode", allowed={"single", "multi"})
        ),
        allowed_domains=_coerce_string_list(scan_raw, "allowed_domains", warnings, "scan.allowed_domains"),
        allow_subdomains=_coerce(scan_raw, "allow_subdomains", bool, True, warnings, "scan.allow_subdomains"),
        default_targets=_coerce_string_list(scan_raw, "default_targets", warnings, "scan.default_targets"),
        parallel=ParallelSettings(
            enabled=_coerce(scan_parallel_raw, "enabled", bool, True, warnings, "scan.parallel.enabled"),
            max_workers=_coerce(
                scan_parallel_raw,
                "max_workers",
                int,
                DEFAULT_TASK_THREADS,
                warnings,
                "scan.parallel.max_workers",
                minimum=1,
                maximum=200,
            ),
            timeout=_coerce(
                scan_parallel_raw,
                "timeout",
                float,
                DEFAULT_TASK_TIMEOUT,
                warnings,
                "scan.parallel.timeout",
                minimum=1,
                maximum=3600,
            ),
            retry=RetrySettings(
                enabled=_coerce(
                    scan_retry_raw, "enabled", bool, True, warnings, "scan.parallel.retry.enabled"
                ),
                max_attempts=_coerce(
                    scan_retry_raw,
                    "max_attempts",
                    int,
                    DEFAULT_TASK_RETRIES,
                    warnings,
                    "scan.parallel.retry.max_attempts",
                    minimum=1,
                    maximum=10,
                ),
            ),
        ),
    )

    return AppConfig(
        scanner=scanner,
        modules=modules,
        reports=reports,
        plugins=plugins,
        logging=logging_settings,
        passive_recon=passive_recon,
        scan=scan,
        profile=profile,
        warnings=warnings,
    )


def load_config(
    profile: Optional[str] = None,
    overrides: Optional[Dict[str, Any]] = None,
    config_path: Optional[Path] = None,
    environ: Optional[Dict[str, str]] = None,
) -> AppConfig:
    """Load configuration with precedence:
    defaults < config.yaml < passive_recon.yaml < scan.yaml < profile < env < CLI overrides."""
    warnings: List[str] = []
    raw = _load_yaml(config_path or DEFAULT_CONFIG_PATH)
    raw = _deep_merge(raw, _load_yaml(PASSIVE_RECON_CONFIG_PATH))
    raw = _deep_merge(raw, _load_yaml(SCAN_CONFIG_PATH))

    if profile:
        profile_path = PROFILES_DIR / f"{profile}.yaml"
        if profile_path.exists():
            raw = _deep_merge(raw, _load_yaml(profile_path))
        else:
            known = ", ".join(available_profiles()) or "none"
            warnings.append(f"Unknown profile '{profile}' (available: {known}) -> ignoring profile")
            profile = None

    raw = _deep_merge(raw, _env_overrides(environ if environ is not None else os.environ))
    raw = _deep_merge(raw, overrides or {})

    return _build_config(raw, warnings, profile)
