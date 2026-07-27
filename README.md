# CyberRecon

[![CI](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml/badge.svg)](https://github.com/gkosklu251903/CyberRecon/actions/workflows/ci.yml)

AI Assisted Security Recon Framework.

CyberRecon performs HTTP/security header analysis, technology detection, network/DNS/SSL discovery, content discovery, and port/service scanning against a target, then scores the findings and generates HTML/PDF/JSON reports.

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
