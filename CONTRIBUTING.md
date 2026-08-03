# Contributing to CyberRecon

Thanks for considering a contribution. This document covers the local dev setup, coding
standards, and the PR process.

## Development setup

```bash
git clone https://github.com/gkosklu251903/CyberRecon.git
cd CyberRecon

python -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt   # installs requirements.txt + test/lint/security tools
```

For the React dashboard (`frontend/`):

```bash
cd frontend
npm install
npm run dev   # http://127.0.0.1:5173, proxies /backend-api to the FastAPI backend
```

Run the backend alongside it:

```bash
python cyberrecon.py dashboard --host 127.0.0.1 --port 8000 --reload
```

## Coding standards

| Tool      | Purpose                              | Command                          |
|-----------|---------------------------------------|-----------------------------------|
| Ruff      | Linting + import sorting               | `ruff check .`                    |
| Black     | Code formatting                        | `black --check .`                 |
| mypy      | Static type checking (informational)   | `mypy .`                          |
| Bandit    | Static security analysis               | `bandit -r . -x ./.venv,./tests -ll` |
| pip-audit | Dependency vulnerability scan          | `pip-audit -r requirements.txt`   |

Notes:
- Ruff's `I` rule set already enforces isort-compatible import ordering
  (`pyproject.toml`'s `[tool.ruff.lint]`), so there's no separate `isort` invocation —
  running `ruff check .` covers both linting and import order.
- `mypy` runs in CI as an informational, non-blocking step: most of the codebase
  predates type annotations, so it isn't a hard gate yet (see [ROADMAP.md](ROADMAP.md)).
  New code is still encouraged to be typed where practical.
- Line length is 110 (`pyproject.toml`).

## Tests

```bash
pytest --cov --cov-report=term-missing   # full suite + coverage report
pytest tests/workflow -q                 # a single test package
```

New code should come with tests. Coverage on the network-I/O scanner modules
(`scanners/*.py`) is intentionally lower than the rest of the codebase — those paths
need real sockets/HTTP and are better covered by integration testing against a live
target than by heavy mocking; keep that in mind before adding brittle mocked tests there.

## Frontend tests

```bash
cd frontend
npm run lint
npx vitest run
```

## Branching & pull requests

1. Branch off `main`: `git checkout -b feat/short-description` (or `fix/…`).
2. Keep commits focused; write messages in the imperative mood
   (`feat(workflow): add step-level retry`), matching this repo's existing history.
3. Before opening a PR: `pytest`, `ruff check .`, `black --check .` must all pass —
   the same checks CI (`.github/workflows/ci.yml`) runs on every push and PR.
4. Describe *why* the change is needed in the PR description, not just what changed.
5. One logical change per PR — avoid bundling unrelated fixes/features.

## Reporting bugs / requesting features

Open a GitHub issue with steps to reproduce (for bugs) or the use case (for features).
For security vulnerabilities, do **not** open a public issue — see [SECURITY.md](SECURITY.md).
