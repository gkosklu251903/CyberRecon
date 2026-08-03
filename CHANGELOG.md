# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Final v1.0 release-readiness pass: `LICENSE`, `CHANGELOG.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SECURITY.md`, `ROADMAP.md`, `.env.example`, and `docs/`
  (architecture, API, workflow, plugin SDK, database, deployment).
- Docker Compose stack with dedicated `postgres`, `backend`, and `frontend` services
  alongside the existing ad-hoc CLI runner.
- `release.yml` GitHub Actions workflow: tag-triggered Docker image build/push and
  GitHub Release creation.
- Non-blocking `mypy` static type-checking step in CI.
- New unit tests for `reporting/pdf_report.py`, `reporting/report_generator.py`,
  `reporting/report_context.py`, `risk/risk_engine.py`, and `risk/scoring.py` (all now
  at 100% coverage; overall coverage 64% → 66%, 701 → 737 tests).

### Fixed
- Repo-wide `black`/`ruff` formatting and import-order cleanup — CI's lint job had
  never actually been exercised against the full codebase before this release.
- `core/constants.py`'s `VERSION` (shown in every CLI command's banner and by
  `python cyberrecon.py version`) was still `3.0.0-alpha`; bumped to `1.0.0` to match
  this release. `frontend/package.json`'s version bumped to `1.0.0` for the same reason.

## [1.0.0] - 2026-08-03

First tagged release. CyberRecon grew from a single-target HTTP/header scanner into a
modular recon framework usable from the CLI, a REST API, or a web dashboard, all sharing
one scanning/reporting core.

### Added
- **Core scanning engine**: HTTP/security-header analysis, DNS/SSL discovery, network
  service discovery, web content discovery, multi-target scanning with a task manager.
- **Deep web analysis**: JavaScript/HTML/meta/forms/cookies/CORS/CSP/redirect-chain/
  favicon fingerprinting.
- **Secret discovery**: exposed `.env`/backup/config files, git exposure, directory
  listing, masked secret-pattern scanning.
- **API discovery**: REST/GraphQL/OpenAPI endpoint discovery, Swagger/OpenAPI parsing,
  method/auth/rate-limit inspection.
- **CMS & framework fingerprinting**: CMS, backend/frontend framework, web server, CDN,
  WAF, and passive database fingerprinting with version/EOL status.
- **Authentication & session security analysis**: login form discovery, session-cookie
  flags, JWT structural analysis, CSRF/MFA/password-policy heuristics.
- **Risk & intelligence engine**: weighted risk scoring, MITRE ATT&CK mapping, OWASP
  Top 10 correlation, recommendation engine, attack-surface graph, passive threat
  intelligence, historical risk trends.
- **Rule-based decision engine** and **security posture assessment**.
- **CVE intelligence & vulnerability risk correlation**, **privilege-escalation
  intelligence engine**, **CTF evidence-chain & progress engine**.
- **Professional multi-format reporting**: HTML, JSON, and PDF report generation.
- **Plugin architecture**: a developer-facing SDK (`sdk/`) plus an internal
  discover/validate/register/execute runtime (`plugins/`), with built-in plugins and a
  documented example plugin.
- **Distributed scan engine**: cluster coordination for horizontally-scaled scanning.
- **Workflow engine**: multi-step scan pipelines with checkpointing, resume, retry, and
  parallel execution.
- **FastAPI REST API & JWT authentication**: role-based (ADMIN/ANALYST/VIEWER) access
  to scans, reports, evidence, plugins, workflows, and cluster status, with interactive
  Swagger docs at `/docs`.
- **React + TypeScript web dashboard** (`frontend/`): scan management, live progress,
  findings/risk charts, asset view, report viewer, dark mode.
- **Persistence layer**: SQLAlchemy 2.x models + Alembic migrations, SQLite for local
  development and PostgreSQL for production, behind a single environment-driven
  connection resolver.
- **YAML-driven configuration** with scan profiles (`quick`/`full`/`web`/`network`/`ctf`).
- **Docker & Docker Compose support** for containerized scanning.
- **CI**: automated test, lint (Ruff/Black), and security (Bandit/pip-audit) checks on
  every push and pull request.
