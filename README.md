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

| Variable    | Default | Description                          |
|-------------|---------|---------------------------------------|
| `LOG_LEVEL` | `INFO`  | `DEBUG`, `INFO`, `WARNING`, `ERROR`   |
| `TIMEOUT`   | `5`     | HTTP request timeout, in seconds      |
| `THREADS`   | `50`    | Concurrent workers for port scanning  |

Set them via `-e` on `docker run` or the `environment:` block in `docker-compose.yml`.

## Usage

```bash
python cyberrecon.py scan <target> [OPTIONS]
python cyberrecon.py plugins
python cyberrecon.py plugin enable|disable|list <name>
python cyberrecon.py version
```

Run `python cyberrecon.py scan --help` for the full list of scan options (`--ports`, `--port-range`, `--html`, `--pdf`, `--json-report`, `--all`, `--output-file`, ...).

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
