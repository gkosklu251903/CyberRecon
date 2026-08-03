# CyberRecon

[![CI](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml/badge.svg)](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**AI-assisted security reconnaissance framework** — one scanning/reporting core, three
ways in: a CLI, a REST API, and a React web dashboard.

## Overview

CyberRecon performs HTTP/security-header analysis, technology & CMS fingerprinting,
network/DNS/SSL discovery, content discovery, port/service scanning, secret discovery,
and REST/GraphQL/OpenAPI API discovery against a target — then correlates the findings
against MITRE ATT&CK/OWASP Top 10, scores overall risk, and generates HTML/JSON/PDF
reports. Multi-step scans can be orchestrated through a checkpointed **workflow engine**,
extended through a **plugin SDK**, and scaled out through a **distributed scan cluster**.
Everything is backed by the same core whether you drive it from `python cyberrecon.py`,
`POST /api/scan`, or the web dashboard.

## Features

- **Core scanning**: HTTP/headers, DNS/SSL, network/port/service discovery, content
  discovery, multi-target batches with a task manager (retries, per-target timeout,
  live progress).
- **Deep web analysis**: JS/HTML/meta/forms/cookies/CORS/CSP/redirects/favicon.
- **Secret discovery**: exposed `.env`/backups/config, git exposure, directory listing,
  masked secret-pattern scanning.
- **API discovery**: REST/GraphQL/OpenAPI endpoints, Swagger/OpenAPI parsing, method/
  auth/rate-limit inspection.
- **CMS & framework fingerprinting**: CMS/backend/frontend framework/server/CDN/WAF,
  with version + EOL status.
- **Auth & session security**: login form discovery, session-cookie flags, JWT
  structural analysis, CSRF/MFA/password-policy heuristics.
- **Risk & intelligence**: weighted risk scoring, MITRE ATT&CK mapping, OWASP Top 10
  correlation, recommendation engine, attack-surface graph, passive threat intel,
  historical risk trends, rule-based decision engine, security posture assessment.
- **CVE intelligence**, **privilege-escalation intelligence**, **CTF evidence chain &
  progress tracking**.
- **Workflow engine**: multi-step pipelines with checkpointing, resume, retry, and
  parallel execution.
- **Plugin SDK**: write custom scanners against a documented base-class interface;
  built-in plugins ship in the box.
- **Distributed scan engine**: cluster coordination for horizontally-scaled scanning.
- **FastAPI REST API**: JWT-authenticated (role-based: ADMIN/ANALYST/VIEWER), interactive
  docs at `/docs`.
- **React + TypeScript web dashboard**: scan management, live progress, findings/risk
  charts, asset view, report viewer, dark mode.
- **Persistence**: SQLAlchemy 2.x + Alembic, SQLite for local dev, PostgreSQL for
  production, behind one environment-driven connection resolver.
- **Docker / Docker Compose**: containerized CLI, backend, frontend, and database.

## Architecture

```text
        CLI (core/cli.py)        REST API (dashboard/)        React Dashboard (frontend/)
               │                          │                              │
               │                          │           /backend-api proxy │
               └──────────────┬───────────┴──────────────────────────────┘
                               ▼
              Core Engines: Scanners · Workflow Engine · Plugin Runtime
              Decision Engine · Risk/Threat Intel · Distributed Cluster
                               │
                               ▼
             Persistence (database/): SQLite (dev) / PostgreSQL (prod)
                               │
                               ▼
                  Reports (HTML/JSON/PDF) · Evidence Chain
```

The CLI, REST API, and web dashboard are three entry points into the same core — none of
them re-implement scanning, scoring, or reporting logic. See
[docs/architecture.md](docs/architecture.md) for the full subsystem breakdown.

## Screenshots

| | |
|---|---|
| ![Login](docs/screenshots/login.png) | ![Dashboard overview](docs/screenshots/dashboard-overview.png) |
| ![Scan report view](docs/screenshots/scan-report.png) | ![Plugins page](docs/screenshots/plugins.png) |

*(Captured from a real scan against `https://example.com`, running the actual FastAPI
backend + React dashboard.)*

## Installation

### Local (Python)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python cyberrecon.py scan example.com --all
```

### Docker Installation

Build and run just the CLI image:

```bash
docker build -t cyberrecon .
docker run --rm -v "$(pwd)/output:/app/output" cyberrecon scan example.com --all
```

Convenience scripts are also available:

```bash
./scripts/docker_build.sh
./scripts/docker_run.sh scan example.com --all
```

Or bring up the full stack (PostgreSQL + FastAPI backend + React dashboard) with Docker
Compose — see [Quick Start](#quick-start) below and [docs/deployment.md](docs/deployment.md)
for the complete guide, including production hardening notes.

#### Environment variables

| Variable                   | Default                          | Description                                    |
|-----------------------------|-----------------------------------|-------------------------------------------------|
| `CYBERRECON_LOG_LEVEL`      | `INFO`                            | `DEBUG`, `INFO`, `WARNING`, `ERROR`             |
| `CYBERRECON_TIMEOUT`        | `5`                                | HTTP/scanner timeout, in seconds                |
| `CYBERRECON_THREADS`        | `50`                               | Concurrent workers for scanning                 |
| `CYBERRECON_ENV`            | unset (→ development)             | `production` switches persistence to PostgreSQL |
| `CYBERRECON_DATABASE_URL`   | unset                              | Overrides `config/database.yaml` entirely       |
| `CYBERRECON_JWT_SECRET`     | dev placeholder (see `config/api.yaml`) | REST API JWT signing secret — rotate in prod |

Copy [.env.example](.env.example) to `.env` and adjust. Set values via `-e` on
`docker run` or the `environment:` block in `docker-compose.yml`.

## Quick Start

The fastest way to see everything working — CLI, API, dashboard, and a real Postgres
database — is Docker Compose:

```bash
cp .env.example .env
docker compose up -d postgres backend frontend
```

Then:

1. Open the dashboard at **http://localhost:5173**.
2. Log in with a seed user (`admin` / `changeme` — see [Dashboard](#dashboard); rotate
   this before any non-local use, per [SECURITY.md](SECURITY.md)).
3. Start a scan against a target, watch it run, open the generated report.

Or, without Docker, run a single scan straight from the CLI:

```bash
python cyberrecon.py scan example.com --all
```

## CLI Usage

```bash
python cyberrecon.py scan <target> [OPTIONS]
python cyberrecon.py plugins
python cyberrecon.py plugin enable|disable|list <name>
python cyberrecon.py dashboard [--host] [--port] [--reload]
python cyberrecon.py attack-surface <target>
python cyberrecon.py vulnerabilities <target>
python cyberrecon.py secrets <target>
python cyberrecon.py report ...
python cyberrecon.py version
```

Run `python cyberrecon.py scan --help` for the full list of scan options (`--ports`,
`--port-range`, `--html`, `--pdf`, `--json-report`, `--all`, `--output-file`,
`--profile`, `--threads`, `--timeout`, `--wordlist`, ...).

### Multi-target scanning

`scan` accepts more than one target — literal hosts/URLs, and/or paths to `.txt`/`.csv`
target list files (mixed freely):

```bash
python cyberrecon.py scan targets.txt
python cyberrecon.py scan example.com testphp.vulnweb.com demo.testfire.net
python cyberrecon.py scan targets.txt --task-threads 20
```

`.txt` files take one target per line (`#` for comments). `.csv` files use a
`target`/`host`/`url` header column if present, otherwise the first column of every row.

With more than one target, CyberRecon runs each as an independent task in a thread pool,
shows a live progress bar, retries failed targets, and enforces a per-target timeout so
one hung target can't stall the batch. Per-target reports (if `--html`/`--pdf`/
`--json-report`/`--all` are set) are written to `--report-dir` alongside a single
`summary.json` aggregating every target's host/status/risk. Task-manager behavior is
controlled separately from per-target scan settings:

| Flag              | Config key              | Default | Meaning                                    |
|-------------------|--------------------------|---------|----------------------------------------------|
| `--task-threads`  | `multi_target.threads`  | `10`    | Targets scanned in parallel                  |
| `--task-retries`  | `multi_target.retries`  | `3`     | Retry attempts for a failed target           |
| `--task-timeout`  | `multi_target.timeout`  | `60`    | Max seconds before a target is marked failed |

(`--threads`/`--timeout`/`--retries` still control concurrency *within* each target's own
scan — port probing, content discovery, HTTP retries — same as single-target mode.)

### Scan modules

Every scan combines the modules below (each independently toggleable via
`--no-<module>` or `modules.<name>` in config/a profile):

<details>
<summary><strong>Advanced web analysis</strong></summary>

- **JavaScript**: inline vs. internal/external scripts, minified detection, file sizes,
  mixed-content (HTTP-on-HTTPS) scripts
- **HTML comments**: flags comments leaking debug/staging info or credentials
- **Meta tags**: generator, author, robots, viewport, description
- **Forms & login pages**: method/action/input count/password fields/CSRF token
  presence, plus active probes for common login endpoints (`/login`, `/admin`, `/auth`, ...)
- **Cookies**: Secure/HttpOnly/SameSite/Domain/Path per cookie
- **CORS**: reads `Access-Control-Allow-*` headers and actively probes for
  reflected-origin misconfiguration
- **CSP**: directive-by-directive parsing (not just presence) — flags wildcards,
  `unsafe-inline`/`unsafe-eval`, missing `object-src`/`frame-ancestors`
- **Redirect chain**: every hop from the original request to the final response
- **Assets & external domains**: CSS/JS/images/fonts, and which third-party domains
  (Google Fonts, Cloudflare, cdnjs, ...) they're served from
- **Favicon**: size + `mmh3`/SHA-256 hashes (Shodan-style fingerprinting)

Control with `--web-analysis`/`--no-web-analysis`, or `modules.web_analysis` in config.
</details>

<details>
<summary><strong>Secret discovery</strong></summary>

- **Sensitive files**: `.env`, `.env.local`, `credentials.json`, `secrets.yml`,
  `id_rsa`, `database.sql`, `config.php.bak`, ... — reports path + HTTP status for
  anything accessible
- **Backup files**: `.zip`, `.tar`, `.gz`, `.bak`, `.old`, `.orig` naming patterns
- **Git exposure**: checks `/.git/HEAD` and `/.git/config` — reported conservatively as
  a *possible* configuration issue, not an assumed full repo dump
- **Directory listing**: autoindex ("Index of /") signatures on common directories
- **Config file classification**: type + risk level for everything the above two found
- **Secret scanner**: regex-based detection of API keys, JWTs, OAuth client IDs, webhook
  URLs, cloud storage endpoints, and private-key blocks in the page HTML and same-host
  JavaScript files, plus environment-variable-name exposure (`DB_HOST`, `API_KEY`,
  `SECRET_KEY`, ...) and debug-output signatures — every matched value is **masked** in
  reports (e.g. `sk_live_****************`), never shown in full

| Finding | Risk |
|---|---|
| `.env` (or equivalent) accessible | Critical |
| Backup file exposed | High |
| Git exposure | Critical |
| Directory listing | Medium |
| Debug information exposed | Medium |

Control with `--secret-discovery`/`--no-secret-discovery`, or `modules.secret_discovery`
in config.
</details>

<details>
<summary><strong>API discovery</strong></summary>

- **Endpoint discovery**: probes common paths (`/api`, `/api/v1`, `/api/v2`, `/rest`,
  `/graphql`, `/swagger`, `/swagger-ui`, `/openapi.json`, `/openapi.yaml`, `/docs`,
  `/redoc`, plus a few debug/internal-looking paths) and reports which are accessible
- **Swagger/OpenAPI**: fetches and parses `swagger.json`/`swagger.yaml`/`openapi.json`/
  `openapi.yaml` if exposed — API name, version, endpoint count, declared authentication
  schemes
- **GraphQL**: detects `/graphql` and `/api/graphql`, and sends a minimal read-only
  introspection query to check whether introspection is enabled
- **REST methods**: sends `OPTIONS` to each discovered endpoint and reads the `Allow`
  header for supported HTTP methods (GET/POST/PUT/DELETE/PATCH) — never issues an
  actual PUT/DELETE/PATCH
- **Authentication discovery**: infers the auth mechanism (Basic/Bearer/Digest/API
  key/session cookie) from response headers and 401/403 challenges already collected
  during endpoint discovery
- **Rate limiting**: reads `X-RateLimit-*`, `RateLimit-*`, and `Retry-After` headers off
  accessible endpoints
- **JSON schema**: for endpoints returning JSON, reports root type (object/array),
  field count, and nested-object count

| Finding | Risk |
|---|---|
| Public Swagger/OpenAPI spec exposed | Medium |
| Exposed API documentation (`/docs`, `/redoc`, `/swagger-ui`, ...) | Medium |
| Debug/internal API endpoint accessible | High |
| GraphQL introspection enabled | Medium |
| State-changing HTTP method advertised | Medium |
| No authentication mechanism detected | High |
| Missing rate-limit headers | Low |

Control with `--api-discovery`/`--no-api-discovery`, or `modules.api_discovery` in config.
</details>

<details>
<summary><strong>CMS & framework fingerprint</strong></summary>

- **CMS**: WordPress, Joomla, Drupal, Ghost, Magento, PrestaShop, OpenCart, TYPO3 — via
  meta generator tag, HTML markers, response headers/cookies, plus a small set of
  read-only static-file/directory probes (e.g. `/wp-login.php`, `/CHANGELOG.txt`) used
  to confirm a match and extract a version where possible
- **Backend framework**: Laravel, Django, Flask, FastAPI, Express.js, ASP.NET Core,
  Spring Boot, Ruby on Rails, Phoenix, NestJS — from cookie names, response headers, and
  HTML markers (passive only, no extra requests)
- **Frontend framework/library**: React, Angular, Vue.js, Next.js, Nuxt.js, Svelte,
  Bootstrap, Tailwind CSS — from HTML/script markers and (for Tailwind) a
  utility-class density heuristic
- **Programming language**: best-effort guess (PHP/Python/Java/Node.js/C#/Ruby/Go) from
  headers, cookies, and URL extensions
- **Web server**: Apache, Nginx, Caddy, IIS, LiteSpeed, OpenResty, from the `Server`
  header
- **CDN / reverse proxy**: Cloudflare, Fastly, Amazon CloudFront, Akamai, Varnish, from
  response headers
- **WAF**: Cloudflare WAF, ModSecurity, AWS WAF, Imperva Incapsula, Sucuri — passive
  header/cookie signals only, never an attack-style probe sent to trigger a block
- **Database fingerprint**: passive only — scans page content for leaked DB error
  signatures (MySQL/PostgreSQL/Microsoft SQL Server/SQLite); never attempts to reach or
  query a database. When no error is leaked, offers a low-confidence guess correlated
  with the detected CMS/backend framework
- **Version status & confidence**: each detected CMS/backend framework/server is tagged
  `current`/`outdated`/`eol`/`unknown` against a maintained (but necessarily
  approximate) "latest known version" reference, with a 0-100% detection confidence

| Finding | Risk |
|---|---|
| CMS running an end-of-life major version | High |
| CMS/backend framework/server running an outdated version | High |
| Backend framework/server version disclosed via header | Low |
| Database error message leaked in page content | High |
| WAF detected | Info |

Control with `--tech-fingerprint`/`--no-tech-fingerprint`, or `modules.tech_fingerprint`
in config.
</details>

<details>
<summary><strong>Authentication & session security</strong></summary>

- **Auth endpoint discovery**: probes `/login`, `/signin`, `/auth`, `/register`,
  `/signup`, `/logout`, `/signout`, `/forgot-password`, `/reset-password`,
  `/change-password`, `/recover-account`, `/profile`, `/account` and tags each as
  login/registration/logout/recovery/account
- **Login forms**: parses forms on the homepage and any discovered login pages —
  method, action, username/password field names, remember-me checkbox, CSRF token field
- **Session cookies**: Secure/HttpOnly/SameSite/Path/Domain/Expiration and
  session-vs-persistent classification
- **Authentication method**: Bearer/Basic/Digest/API Key/OAuth/Cookie Session, from
  response headers and session-cookie presence
- **JWT analysis**: finds JWTs in cookies/headers/HTML and structurally decodes the
  header + payload (never verifies or cracks the signature) — algorithm, claims,
  `exp`/`iss`/`aud`; the token itself is masked in reports
- **CSRF protection**: hidden form token, anti-CSRF meta tag (`csrf-token`/
  `csrf-param`/`_token`), or an anti-CSRF header referenced in inline JS
  (`X-CSRF-Token`/`X-XSRF-Token`)
- **MFA hints**: passive keyword scan for TOTP/authenticator app/SMS/email
  verification/security key mentions
- **Password policy (passive)**: minimum length, uppercase/number/special-character
  requirements, read from password-input `minlength`/`pattern` attributes and nearby
  hint text

| Finding | Risk |
|---|---|
| Session cookie missing Secure | High |
| Session cookie missing HttpOnly | High |
| Session cookie missing SameSite | Medium |
| JWT uses `alg=none` | Critical |
| JWT has no expiration claim | Medium |
| No CSRF protection detected on a non-GET form | Medium |
| MFA indicators detected | Info |

Control with `--auth-session`/`--no-auth-session`, or `modules.auth_session` in config.
</details>

## REST API

The FastAPI backend (`dashboard/`) exposes the same scanning/reporting core over HTTP,
with JWT-based authentication and three roles (ADMIN/ANALYST/VIEWER):

| Router | Prefix | Examples |
|---|---|---|
| `auth.py` | `/auth` | `POST /auth/login`, `GET /auth/me` |
| `scan.py` | `/api` | `POST /api/scan`, `GET /api/scans`, `GET`/`DELETE /api/scan/{id}` |
| `reports.py` | `/reports` | `GET /reports`, `GET /reports/{id}`, `GET /reports/{id}/download` |
| `evidence.py` | `/evidence` | `GET /evidence` |
| `plugins.py` | `/plugins` | `GET /plugins`, `GET /plugins/{name}`, `POST /plugins/enable`/`disable` |
| `workflow.py` | `/workflow` | `POST /workflow/run`, `GET /workflow/status`, `POST /workflow/resume`/`cancel` |
| `cluster.py` | `/cluster` | `GET /cluster/status`, `GET /cluster/workers`, `POST /cluster/restart-worker` |
| `system.py` | `/system` | `GET /system/info`, `/version`, `/config` |
| `health.py` | — | `GET /health` |
| `legacy.py` | `/api` | pre-Ders-47 endpoints kept for backward compatibility |

Log in via `POST /auth/login`, then send the returned token as
`Authorization: Bearer <token>` on subsequent requests. Interactive Swagger docs are
served at `/docs` (toggle via `config/api.yaml`'s `docs.enabled`). Full endpoint
reference: [docs/api.md](docs/api.md).

## Dashboard

```bash
docker compose up -d postgres backend frontend   # http://localhost:5173
# or, for local dev:
python cyberrecon.py dashboard --host 127.0.0.1 --port 8000 --reload   # backend
cd frontend && npm run dev                                              # frontend
```

The React dashboard (`frontend/`) is the web UI; the FastAPI backend (`dashboard/`)
serves the REST API it talks to (through the `/backend-api` prefix, see
[docs/architecture.md](docs/architecture.md)) plus interactive API docs at `/docs`.

- **Dashboard**: aggregate stats, latest scan, live-updating cards for scans in progress
- **Scan manager**: start/stop scans, browse full scan history
- **Real-time progress**: a WebSocket streams coarse, module-level scan progress
- **Findings**: per-scan findings table filterable by severity
- **Risk charts**: severity distribution, overall risk score, open-port risk, technology
  distribution
- **Asset view**: target/IP/ports/technologies/risk/top recommendation per completed scan
- **Report viewer & export**: view/download the HTML/JSON/PDF report for any scan
- **Evidence**: consolidated evidence chain across completed scans (CTF workflow)
- **Plugins**: enable/disable plugins from the UI — state persists across restarts
- **Settings**: thread count, timeout, default report format, theme (dark mode included)
- **Authentication**: JWT login, role-based (ADMIN/ANALYST/VIEWER) — seed users below

**Seed users** (`config/api.yaml`, dev-only — rotate before any non-local exposure, see
[SECURITY.md](SECURITY.md)):

| Username | Password | Role |
|---|---|---|
| `admin` | `changeme` | ADMIN |
| `analyst` | `changeme` | ANALYST |
| `viewer` | `changeme` | VIEWER |

## Plugin SDK

Extend CyberRecon without touching core code. Write a class against `sdk/plugin.py`'s
`BasePlugin`:

```python
from sdk.plugin import BasePlugin
from sdk.finding import Finding

class MyPlugin(BasePlugin):
    sdk_version = "1.0"
    category = "custom"

    def run(self, context) -> "PluginResult":
        # context gives you the target, config, and a logger
        ...
```

- **Lifecycle**: `initialize()` → `run()` → `cleanup()`, discovered and orchestrated by
  `plugins/manager.py` (discover → validate → register → execute).
- **Built-in plugins**: `plugins/builtin/` (DNS, HTTP, headers, technology). Example to
  learn from: `plugins/examples/sample_plugin.py`.
- **Manage from the CLI**: `python cyberrecon.py plugins`, `plugin enable|disable|list|
  info|validate|run <name>`.
- **Manage from the API/dashboard**: `GET/POST /plugins/...` — enable/disable state
  persists in the database across restarts.

Full guide, manifest format, and a step-by-step walkthrough: [docs/plugin_sdk.md](docs/plugin_sdk.md).

## Configuration

All scanner settings (threads, timeout, retries, user-agent, wordlist, report formats,
plugins, logging) live in [config/config.yaml](config/config.yaml). Resolution order,
lowest to highest precedence:

1. `config/config.yaml` (base defaults)
2. `--profile <name>` (`config/profiles/<name>.yaml`, deep-merged over the base)
3. `CYBERRECON_THREADS` / `CYBERRECON_TIMEOUT` / `CYBERRECON_LOG_LEVEL` env vars
4. CLI flags on the `scan` command (always win)

Invalid values (e.g. a non-numeric timeout) are reported and the built-in default is
used instead — the scan still runs.

Two more config files govern the backend: [config/api.yaml](config/api.yaml) (JWT/API-key
auth, seed users, docs toggle — see [docs/api.md](docs/api.md)) and
[config/database.yaml](config/database.yaml) (SQLite dev / PostgreSQL prod connection
settings — see [docs/database.md](docs/database.md)).

### Profiles

| Profile   | Behavior                                                             |
|-----------|------------------------------------------------------------------------|
| `quick`   | HTTP/header/tech/DNS only — skips port scanning and content discovery |
| `full`    | Everything enabled, high concurrency, all report formats               |
| `web`     | Content discovery focused (uses `wordlists/common.txt`), skips ports  |
| `network` | Port/service focused, high thread count, skips content discovery       |
| `ctf`     | Full scan with `wordlists/ctf.txt`                                     |

### Wordlists

Built-in lists live in [wordlists/](wordlists/): `small.txt`, `common.txt`, `large.txt`,
`ctf.txt`. Point `--wordlist` (or `scanner.wordlist` in a profile/config file) at any of
these or your own file — one path per line, `#` for comments.

## Examples

```bash
# Quick single-target scan, all output formats
python cyberrecon.py scan example.com --all --profile full

# Custom concurrency/timeout
python cyberrecon.py scan example.com --threads 200 --timeout 20

# Multi-target batch from a file
python cyberrecon.py scan targets.txt --task-threads 20

# CTF-flavored wordlist
python cyberrecon.py scan example.com --wordlist wordlists/ctf.txt

# Attack-surface / vulnerability / secrets-only views
python cyberrecon.py attack-surface example.com
python cyberrecon.py vulnerabilities example.com
python cyberrecon.py secrets example.com

# Plugin management
python cyberrecon.py plugins
python cyberrecon.py plugin run technology example.com

# Start a scan via the REST API
curl -X POST http://localhost:8000/api/scan \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"target": "example.com", "profile": "full"}'
```

## Testing

```bash
pip install -r requirements-dev.txt

pytest --cov --cov-report=term-missing   # tests + coverage
ruff check .                             # lint + import order (isort-compatible `I` rules)
black --check .                          # format check
mypy .                                   # type check (informational, see ROADMAP.md)
bandit -r . -x ./.venv,./tests -ll       # static security analysis
pip-audit -r requirements.txt            # dependency vulnerability scan
```

Test suite is organized by domain: `tests/api/`, `tests/workflow/`, `tests/plugins/`,
`tests/database/`, `tests/reporting/`, `tests/risk/`, `tests/distributed/`,
`tests/secrets/`, `tests/vulnerability/`, `tests/attack_surface/`, `tests/privilege/`,
`tests/ctf/`, `tests/sdk/`, `tests/decision/`. Coverage is measured honestly rather than
chased to an arbitrary number: as of this release it's **66% overall (737 tests)**,
concentrated lower in network-I/O scanner modules (which need real sockets/HTTP to test
meaningfully rather than brittle mocks) and at or near 100% across business logic
(workflow, plugins, database, decision engine, risk scoring, report generation).

Frontend: `cd frontend && npm run lint && npx vitest run`.

Every push and pull request runs tests/lint/security checks automatically via
[GitHub Actions](.github/workflows/ci.yml); tagged releases additionally build and
publish a Docker image via [release.yml](.github/workflows/release.yml).

## Roadmap

v1.1 adds WebSocket-driven live updates, a notification center, and export
improvements; v1.2 adds a plugin marketplace, OAuth2, and a Redis-backed task queue;
v2.0 targets multi-tenancy, Kubernetes deployment, and AI-assisted analysis. Full
details: [ROADMAP.md](ROADMAP.md).

## Contributing

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for dev setup, coding
standards, and the PR process, and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community
expectations. Found a security issue? See [SECURITY.md](SECURITY.md) instead of opening
a public issue.

## License

[MIT](LICENSE) © 2026 Goktug Kosklu.
