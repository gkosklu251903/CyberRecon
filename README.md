# CyberRecon

[![CI](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml/badge.svg)](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml)

AI Assisted Security Recon Framework.

CyberRecon performs HTTP/security header analysis, technology detection, network/DNS/SSL discovery, content discovery, port/service scanning, and REST/GraphQL/OpenAPI API discovery against a target, then scores the findings and generates HTML/PDF/JSON reports.

## Installation

### Local (Python)

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python cyberrecon.py scan example.com --all
```

### Docker

Build the image:

```bash
docker build -t cyberrecon .
```

Run a scan (reports land in `./output` on the host):

```bash
docker run --rm -v "$(pwd)/output:/app/output" cyberrecon scan example.com --all
```

Or with Docker Compose:

```bash
docker compose run --rm cyberrecon scan example.com --all
```

Convenience scripts are also available:

```bash
./scripts/docker_build.sh
./scripts/docker_run.sh scan example.com --all
```

#### Environment variables

| Variable               | Default | Description                          |
|-------------------------|---------|---------------------------------------|
| `CYBERRECON_LOG_LEVEL`  | `INFO`  | `DEBUG`, `INFO`, `WARNING`, `ERROR`   |
| `CYBERRECON_TIMEOUT`    | `5`     | HTTP/scanner timeout, in seconds      |
| `CYBERRECON_THREADS`    | `50`    | Concurrent workers for scanning       |

Set them via `-e` on `docker run` or the `environment:` block in `docker-compose.yml`.

## Usage

```bash
python cyberrecon.py scan <target> [OPTIONS]
python cyberrecon.py plugins
python cyberrecon.py plugin enable|disable|list <name>
python cyberrecon.py dashboard [--host] [--port] [--reload]
python cyberrecon.py version
```

Run `python cyberrecon.py scan --help` for the full list of scan options (`--ports`, `--port-range`, `--html`, `--pdf`, `--json-report`, `--all`, `--output-file`, `--profile`, `--threads`, `--timeout`, `--wordlist`, ...).

### Multi-target scanning

`scan` accepts more than one target — literal hosts/URLs, and/or paths to `.txt`/`.csv` target list files (mixed freely):

```bash
python cyberrecon.py scan targets.txt
python cyberrecon.py scan example.com testphp.vulnweb.com demo.testfire.net
python cyberrecon.py scan targets.txt --task-threads 20
```

`.txt` files take one target per line (`#` for comments). `.csv` files use a `target`/`host`/`url` header column if present, otherwise the first column of every row.

With more than one target, CyberRecon runs each as an independent task in a thread pool, shows a live progress bar, retries failed targets, and enforces a per-target timeout so one hung target can't stall the batch. Per-target reports (if `--html`/`--pdf`/`--json-report`/`--all` are set) are written to `--report-dir` alongside a single `summary.json` aggregating every target's host/status/risk. Task-manager behavior is controlled separately from per-target scan settings:

| Flag              | Config key              | Default | Meaning                                    |
|-------------------|--------------------------|---------|----------------------------------------------|
| `--task-threads`  | `multi_target.threads`  | `10`    | Targets scanned in parallel                  |
| `--task-retries`  | `multi_target.retries`  | `3`     | Retry attempts for a failed target           |
| `--task-timeout`  | `multi_target.timeout`  | `60`    | Max seconds before a target is marked failed |

(`--threads`/`--timeout`/`--retries` still control concurrency *within* each target's own scan — port probing, content discovery, HTTP retries — same as single-target mode.)

## Configuration

All scanner settings (threads, timeout, retries, user-agent, wordlist, report formats, plugins, logging) live in [config/config.yaml](config/config.yaml). Resolution order, lowest to highest precedence:

1. `config/config.yaml` (base defaults)
2. `--profile <name>` (`config/profiles/<name>.yaml`, deep-merged over the base)
3. `CYBERRECON_THREADS` / `CYBERRECON_TIMEOUT` / `CYBERRECON_LOG_LEVEL` env vars
4. CLI flags on the `scan` command (always win)

Invalid values (e.g. a non-numeric timeout) are reported and the built-in default is used instead — the scan still runs.

### Profiles

| Profile   | Behavior                                                             |
|-----------|------------------------------------------------------------------------|
| `quick`   | HTTP/header/tech/DNS only — skips port scanning and content discovery |
| `full`    | Everything enabled, high concurrency, all report formats               |
| `web`     | Content discovery focused (uses `wordlists/common.txt`), skips ports  |
| `network` | Port/service focused, high thread count, skips content discovery       |
| `ctf`     | Full scan with `wordlists/ctf.txt`                                     |

```bash
python cyberrecon.py scan example.com --profile full
python cyberrecon.py scan example.com --threads 200 --timeout 20
python cyberrecon.py scan example.com --wordlist wordlists/ctf.txt
```

### Wordlists

Built-in lists live in [wordlists/](wordlists/): `small.txt`, `common.txt`, `large.txt`, `ctf.txt`. Point `--wordlist` (or `scanner.wordlist` in a profile/config file) at any of these or your own file — one path per line, `#` for comments.

### Advanced web analysis

Every scan (unless `--no-web-analysis` or a profile that disables `modules.web_analysis`, e.g. `quick`/`network`) also runs a page-level analysis pass:

- **JavaScript**: inline vs. internal/external scripts, minified detection, file sizes, mixed-content (HTTP-on-HTTPS) scripts
- **HTML comments**: flags comments leaking debug/staging info or credentials
- **Meta tags**: generator, author, robots, viewport, description
- **Forms & login pages**: method/action/input count/password fields/CSRF token presence, plus active probes for common login endpoints (`/login`, `/admin`, `/auth`, ...)
- **Cookies**: Secure/HttpOnly/SameSite/Domain/Path per cookie
- **CORS**: reads `Access-Control-Allow-*` headers and actively probes for reflected-origin misconfiguration
- **CSP**: directive-by-directive parsing (not just presence) — flags wildcards, `unsafe-inline`/`unsafe-eval`, missing `object-src`/`frame-ancestors`
- **Redirect chain**: every hop from the original request to the final response
- **Assets & external domains**: CSS/JS/images/fonts, and which third-party domains (Google Fonts, Cloudflare, cdnjs, ...) they're served from
- **Favicon**: size + `mmh3`/SHA-256 hashes (Shodan-style fingerprinting)

Findings from this pass (weak CSP, missing cookie flags, CORS misconfiguration, cleartext login forms, ...) feed into the overall risk score and `findings` list alongside header/port/content findings. Control it independently with `--web-analysis`/`--no-web-analysis`, or `modules.web_analysis` in config.

### Secret discovery

Every scan (unless `--no-secret-discovery` or a profile that disables `modules.secret_discovery`, e.g. `quick`/`network`) also probes for accidentally-exposed secrets:

- **Sensitive files**: `.env`, `.env.local`, `credentials.json`, `secrets.yml`, `id_rsa`, `database.sql`, `config.php.bak`, ... — reports path + HTTP status for anything accessible
- **Backup files**: `.zip`, `.tar`, `.gz`, `.bak`, `.old`, `.orig` naming patterns
- **Git exposure**: checks `/.git/HEAD` and `/.git/config` — reported conservatively as a *possible* configuration issue, not an assumed full repo dump
- **Directory listing**: autoindex ("Index of /") signatures on common directories
- **Config file classification**: type + risk level for everything the above two found
- **Secret scanner**: regex-based detection of API keys, JWTs, OAuth client IDs, webhook URLs, cloud storage endpoints, and private-key blocks in the page HTML and same-host JavaScript files, plus environment-variable-name exposure (`DB_HOST`, `API_KEY`, `SECRET_KEY`, ...) and debug-output signatures — every matched value is **masked** in reports (e.g. `sk_live_****************`), never shown in full

Each finding gets a confidence level (High/Medium/Low) and severity mapped per the risk table below, feeding into the overall risk score alongside every other module's findings:

| Finding | Risk |
|---|---|
| `.env` (or equivalent) accessible | Critical |
| Backup file exposed | High |
| Git exposure | Critical |
| Directory listing | Medium |
| Debug information exposed | Medium |

Control it independently with `--secret-discovery`/`--no-secret-discovery`, or `modules.secret_discovery` in config.

### API discovery

Every scan (unless `--no-api-discovery` or a profile that disables `modules.api_discovery`, e.g. `quick`/`network`) also probes for REST/GraphQL/OpenAPI structure:

- **Endpoint discovery**: probes common paths (`/api`, `/api/v1`, `/api/v2`, `/rest`, `/graphql`, `/swagger`, `/swagger-ui`, `/openapi.json`, `/openapi.yaml`, `/docs`, `/redoc`, plus a few debug/internal-looking paths) and reports which are accessible
- **Swagger/OpenAPI**: fetches and parses `swagger.json`/`swagger.yaml`/`openapi.json`/`openapi.yaml` if exposed — API name, version, endpoint count, declared authentication schemes
- **GraphQL**: detects `/graphql` and `/api/graphql`, and sends a minimal read-only introspection query to check whether introspection is enabled
- **REST methods**: sends `OPTIONS` to each discovered endpoint and reads the `Allow` header for supported HTTP methods (GET/POST/PUT/DELETE/PATCH) — never issues an actual PUT/DELETE/PATCH
- **Authentication discovery**: infers the auth mechanism (Basic/Bearer/Digest/API key/session cookie) from response headers and 401/403 challenges already collected during endpoint discovery
- **Rate limiting**: reads `X-RateLimit-*`, `RateLimit-*`, and `Retry-After` headers off accessible endpoints
- **JSON schema**: for endpoints returning JSON, reports root type (object/array), field count, and nested-object count

| Finding | Risk |
|---|---|
| Public Swagger/OpenAPI spec exposed | Medium |
| Exposed API documentation (`/docs`, `/redoc`, `/swagger-ui`, ...) | Medium |
| Debug/internal API endpoint accessible | High |
| GraphQL introspection enabled | Medium |
| State-changing HTTP method advertised | Medium |
| No authentication mechanism detected | High |
| Missing rate-limit headers | Low |

Control it independently with `--api-discovery`/`--no-api-discovery`, or `modules.api_discovery` in config.

### CMS & framework fingerprint

Every scan (unless `--no-tech-fingerprint` or a profile that disables `modules.tech_fingerprint`, e.g. `quick`/`network`) also fingerprints the technology stack:

- **CMS**: WordPress, Joomla, Drupal, Ghost, Magento, PrestaShop, OpenCart, TYPO3 — via meta generator tag, HTML markers, response headers/cookies, plus a small set of read-only static-file/directory probes (e.g. `/wp-login.php`, `/CHANGELOG.txt`) used to confirm a match and extract a version where possible
- **Backend framework**: Laravel, Django, Flask, FastAPI, Express.js, ASP.NET Core, Spring Boot, Ruby on Rails, Phoenix, NestJS — from cookie names, response headers, and HTML markers (passive only, no extra requests)
- **Frontend framework/library**: React, Angular, Vue.js, Next.js, Nuxt.js, Svelte, Bootstrap, Tailwind CSS — from HTML/script markers and (for Tailwind) a utility-class density heuristic
- **Programming language**: best-effort guess (PHP/Python/Java/Node.js/C#/Ruby/Go) from headers, cookies, and URL extensions
- **Web server**: Apache, Nginx, Caddy, IIS, LiteSpeed, OpenResty, from the `Server` header
- **CDN / reverse proxy**: Cloudflare, Fastly, Amazon CloudFront, Akamai, Varnish, from response headers
- **WAF**: Cloudflare WAF, ModSecurity, AWS WAF, Imperva Incapsula, Sucuri — passive header/cookie signals only, never an attack-style probe sent to trigger a block
- **Database fingerprint**: passive only — scans page content for leaked DB error signatures (MySQL/PostgreSQL/Microsoft SQL Server/SQLite); never attempts to reach or query a database. When no error is leaked, offers a low-confidence guess correlated with the detected CMS/backend framework
- **Version status & confidence**: each detected CMS/backend framework/server is tagged `current`/`outdated`/`eol`/`unknown` against a maintained (but necessarily approximate) "latest known version" reference, with a 0-100% detection confidence

| Finding | Risk |
|---|---|
| CMS running an end-of-life major version | High |
| CMS/backend framework/server running an outdated version | High |
| Backend framework/server version disclosed via header | Low |
| Database error message leaked in page content | High |
| WAF detected | Info |

Control it independently with `--tech-fingerprint`/`--no-tech-fingerprint`, or `modules.tech_fingerprint` in config.

### Authentication & session security

Every scan (unless `--no-auth-session` or a profile that disables `modules.auth_session`, e.g. `quick`/`network`) also analyzes authentication and session handling:

- **Auth endpoint discovery**: probes `/login`, `/signin`, `/auth`, `/register`, `/signup`, `/logout`, `/signout`, `/forgot-password`, `/reset-password`, `/change-password`, `/recover-account`, `/profile`, `/account` and tags each as login/registration/logout/recovery/account
- **Login forms**: parses forms on the homepage and any discovered login pages — method, action, username/password field names, remember-me checkbox, CSRF token field
- **Session cookies**: Secure/HttpOnly/SameSite/Path/Domain/Expiration and session-vs-persistent classification, scoped to cookies identified as session cookies by name (a narrower, session-specific companion to the blanket cookie check in [Advanced web analysis](#advanced-web-analysis) — both can flag the same cookie under different finding types if both modules are enabled)
- **Authentication method**: Bearer/Basic/Digest/API Key/OAuth/Cookie Session, from response headers and session-cookie presence
- **JWT analysis**: finds JWTs in cookies/headers/HTML and structurally decodes the header + payload (never verifies or cracks the signature) — algorithm, claims, `exp`/`iss`/`aud`; the token itself is masked in reports
- **CSRF protection**: hidden form token, anti-CSRF meta tag (`csrf-token`/`csrf-param`/`_token`), or an anti-CSRF header referenced in inline JS (`X-CSRF-Token`/`X-XSRF-Token`)
- **MFA hints**: passive keyword scan for TOTP/authenticator app/SMS/email verification/security key mentions
- **Password policy (passive)**: minimum length, uppercase/number/special-character requirements, read from password-input `minlength`/`pattern` attributes and nearby hint text

| Finding | Risk |
|---|---|
| Session cookie missing Secure | High |
| Session cookie missing HttpOnly | High |
| Session cookie missing SameSite | Medium |
| JWT uses `alg=none` | Critical |
| JWT has no expiration claim | Medium |
| No CSRF protection detected on a non-GET form | Medium |
| MFA indicators detected | Info |

Control it independently with `--auth-session`/`--no-auth-session`, or `modules.auth_session` in config.

## Web dashboard

```bash
python cyberrecon.py dashboard --host 127.0.0.1 --port 8000
```

Starts a local FastAPI web server for managing scans from a browser instead of the terminal, at `http://127.0.0.1:8000`:

- **Dashboard**: aggregate stats (targets scanned, severity counts), the latest scan, and live-updating cards for any scan currently in progress
- **Scan manager**: start a scan (target + profile + ports), stop one, browse full scan history
- **Real-time progress**: a WebSocket (`/ws/scan/{id}`) streams coarse, module-level progress ("Port/service scanning", 50%, ...) as `Scanner.scan()` completes each stage — the same `Scanner` class the CLI uses, run in a background thread so it never blocks the web server
- **Findings**: per-scan findings table filterable by severity
- **Risk charts**: severity distribution, overall risk score, open-port risk distribution, and technology-category distribution, rendered as dependency-free inline bar charts (no external JS charting library, no CDN — this stays usable fully offline)
- **Asset view**: target/IP/open ports/technologies/risk/top recommendation across every completed scan
- **Report viewer & export**: view the HTML/JSON/PDF report for any scan inline in the browser, or download it with one click
- **Search**: filter scan history / assets by target, technology, or risk level
- **Settings**: thread count, timeout, default report format, and theme, applied to scans started from the dashboard (the CLI's own `config/config.yaml` is untouched); active plugins are listed read-only
- **Dark mode**: toggle in the sidebar, persisted in the browser; also follows `prefers-color-scheme` by default
- **REST API**: `GET /api/scans`, `GET /api/scan/{id}`, `POST /api/scan`, `DELETE /api/scan/{id}`, plus `/api/stats`, `/api/plugins`, `/api/settings`, and `/api/scan/{id}/report/{fmt}` — full interactive docs at `/docs`

Scan history and report file paths persist in a local SQLite database (`output/dashboard.db`); generated reports are written to `output/dashboard/<scan_id>/`.

**Known limitations, by design for this first pass:**
- **No authentication.** The dashboard is unauthenticated — run it locally or behind your own access controls, the same trust model as the CLI today.
- **"Stop scan" is best-effort.** CyberRecon's scanners have no mid-scan cancellation hook, so stopping a running scan marks it cancelled in the dashboard immediately, but any HTTP requests it already issued will still complete in the background before the thread exits.

## Development

Install dev tooling (tests, lint, security scanners):

```bash
pip install -r requirements-dev.txt
```

```bash
pytest --cov --cov-report=term-missing   # tests + coverage
ruff check .                             # lint
black --check .                          # format check
bandit -r . -x ./.venv,./tests -ll       # static security analysis
pip-audit -r requirements.txt            # dependency vulnerability scan
```

Every push and pull request runs these checks automatically via [GitHub Actions](.github/workflows/ci.yml).
