# Architecture

CyberRecon is a layered security-reconnaissance framework. A shared set of "core engines"
implements every recon/analysis capability; three different front-ends (a CLI, a REST
API, and a React SPA) drive the same engines, and a single SQLAlchemy persistence layer
backs both the CLI and the API.

```text
                     ┌───────────────────────────────────────────┐
                     │                Front-ends                  │
                     │                                             │
                     │  CLI (core/cli.py, Typer)                   │
                     │  REST API (dashboard/, FastAPI)              │
                     │  React Dashboard (frontend/, SPA over        │
                     │   /backend-api)                              │
                     └───────────────────┬─────────────────────────┘
                                         │
                     ┌───────────────────▼─────────────────────────┐
                     │              Core Engines                    │
                     │  Scanners (scanners/) · Workflow Engine        │
                     │  (core/workflow/) · Plugin Runtime             │
                     │  (plugins/ + sdk/) · Decision Engine           │
                     │  (core/decision/) · Distributed Scan Engine    │
                     │  (core/distributed/) · plus attack_surface/,   │
                     │  correlation/, ctf/, history/, posture/,       │
                     │  privilege/, risk/, secrets/, threat_intel/,   │
                     │  vulnerability/, passive_recon/, orchestrator/ │
                     └───────────────────┬─────────────────────────┘
                                         │
                     ┌───────────────────▼─────────────────────────┐
                     │                Database                       │
                     │  SQLAlchemy 2.x models (database/models/)      │
                     │  SQLite (dev, data/cyberrecon.db) /            │
                     │  PostgreSQL (prod, CYBERRECON_DATABASE_URL)    │
                     │  Alembic migrations (database/migrations/)     │
                     └───────────────────┬─────────────────────────┘
                                         │
                     ┌───────────────────▼─────────────────────────┐
                     │          Reports / Evidence                    │
                     │  reporting/ (HTML/JSON/PDF) · evidence table   │
                     │  (database/models/evidence.py) · workflow      │
                     │  checkpoints (data/workflow/checkpoints/)      │
                     └───────────────────────────────────────────────┘
```

## Front-ends

### CLI (`core/cli.py`)

The CLI is a single Typer application (`app = typer.Typer()`), launched via
`python cyberrecon.py <command>` (`cyberrecon.py` at the repo root just imports and
invokes `core.cli.app`). It exposes:

- `scan` — runs a single- or multi-target scan through `scanners.scanner.Scanner`,
  optionally in parallel (`core/orchestrator/`), and writes JSON/HTML/PDF reports.
- `plugins` (sub-app) — `list`, `info`, `enable`, `disable`, `validate`, `run`.
- `workflow` (sub-app) — `run`, `resume`, `status`, `cancel` against
  `core/workflow/workflow_manager.WorkflowManager`.
- `cluster` (sub-app) — distributed scan coordination (`core/distributed/`).
- `dashboard` / `api start` — launches the same FastAPI app described below
  (`dashboard.app.run`), either as the full web dashboard or as a headless API entry
  point that reads its host/port from `config/api.yaml`.

### REST API + web backend (`dashboard/`)

`dashboard/app.py` assembles the FastAPI application: it loads `config/api.yaml`
(`dashboard/config.py`), registers `RequestContextMiddleware` and exception handlers,
mounts `/static`, and includes every router under `dashboard/routers/` (health, auth,
pages/websocket, scan, legacy, workflow, reports, evidence, plugins, cluster, system).
`dashboard/security/` implements JWT issuing/verification (`jwt.py`), the
ADMIN/ANALYST/VIEWER role vocabulary (`roles.py`), and the YAML-backed user store
(`users.py`); `dashboard/dependencies.py` exposes the `get_current_user`/`require_role`
dependencies every management endpoint uses. See `docs/api.md` for the full endpoint
table.

### React dashboard (`frontend/`)

`frontend/` is a separate React + TypeScript + Vite single-page app — the actual web UI
(distinct from the small Jinja2 pages `dashboard/routers/pages.py` still serves for the
legacy dashboard view). Per `frontend/vite.config.ts`, every backend call is routed
through one namespaced prefix, `/backend-api` (plus `/ws` for the WebSocket), which the
Vite dev server proxies to the FastAPI backend (`http://127.0.0.1:8000` by default,
overridable via `VITE_API_PROXY_TARGET`). Routing everything through this single prefix
means the SPA's own client-side routes (e.g. `/reports`, `/plugins`) never collide with
identically-named backend route prefixes — a bare-path proxy would otherwise swallow a
hard-refresh's document request and return the backend's JSON instead of `index.html`.

## Shared persistence (`database/`)

`database/` is the shared SQLAlchemy 2.x + Alembic layer used by both the CLI and the
dashboard. Models live in `database/models/` (one file per table); `database/session.py`
resolves the database URL and provides the engine/session-factory/`session_scope()`
transaction helper; `database/repositories/` and `database/services/` provide the
query/service layers most routers and CLI code go through. `dashboard/store.py` (the
older raw-sqlite3 helper module) now delegates persistence-heavy operations to this
layer rather than owning its own schema. See `docs/database.md` for full details.

## Extensibility layer (`plugins/` + `sdk/`)

Two packages form CyberRecon's plugin system:

- `plugins/` is the internal runtime: `plugins/loader.py` discovers plugin classes on
  disk, `plugins/registry.py` holds the discovered set, `plugins/manager.py`
  (`PluginManager`) drives discovery → validation → registration → execution and owns
  the enable/disable lifecycle, and `plugins/executor.py` enforces a per-plugin timeout.
- `sdk/` is the developer-facing SDK: `sdk/plugin.py`'s `BasePlugin` is the class a
  plugin author subclasses (it *is* a `plugins.base.Plugin`, so the engine needs no
  special-casing to run one), alongside `sdk/context.py`, `sdk/result.py`,
  `sdk/finding.py`, `sdk/exceptions.py`, and `sdk/config.py`.

See `docs/plugin_sdk.md` for the full authoring guide.

## `core/` engines

| Directory | Purpose |
|---|---|
| `core/attack_surface/` | Builds and scores the target's asset inventory (domains, subdomains, IPs, ports, services, technologies) into an attack-surface graph. |
| `core/correlation/` | Groups a scan's findings by the asset they relate to, producing a structural correlation view and graph. |
| `core/ctf/` | Evidence chain, flag detection/classification, session/progress tracking, and timeline for CTF-style engagements. |
| `core/decision/` | "Decision Engine 2.0" — correlates findings, scores/prioritizes them, and explains the resulting decisions; drives the workflow's decision step. |
| `core/distributed/` | The distributed scan engine: coordinator, worker nodes, task queue/scheduler, heartbeats, and result aggregation across a cluster. |
| `core/history/` | Records each scan and compares it against a target's prior scans (risk trend, new/resolved/persistent findings). |
| `core/orchestrator/` | Coordinates multi-target scan jobs: validation, scope enforcement, parallel execution, retries, and report assembly. |
| `core/passive_recon/` | Passive asset-discovery pipeline: collect → normalize → deduplicate → score confidence, with scope control. |
| `core/posture/` | Aggregates risk/vulnerability/secret/attack-surface signals into a single Security Posture score and grade. |
| `core/privilege/` | Analyzes local privilege-escalation indicators (permissions, services, scheduled tasks) from evidence, Linux and Windows. |
| `core/risk/` | Correlates findings into a full per-finding 0–100 risk breakdown and priority (the newer counterpart to the legacy top-level `risk/`). |
| `core/secrets/` | Credential & Secret Intelligence: detects, classifies, fingerprints, and scores confidence for exposed secrets. |
| `core/threat_intel/` | Passive intelligence providers (ASN, IP, domain, certificate, CDN) behind a common `ThreatIntelProvider` interface. |
| `core/validators/` | Validates and normalizes raw target strings before a scan/workflow accepts them. |
| `core/vulnerability/` | Matches detected technology versions against a local CVE cache and scores/analyzes resulting vulnerabilities. |
| `core/workflow/` | The Workflow Engine: orchestrates every step above into one checkpointed, resumable, retryable pipeline (see `docs/workflow.md`). |

## Other top-level packages

| Directory | Purpose |
|---|---|
| `scanners/` | The per-target `Scanner` and its HTTP/DNS/port/content/analysis building blocks — the engine `scan`/`workflow run` actually drive. |
| `reporting/` | Builds the final report model and renders it to JSON/HTML/PDF (`reporting/renderers/`). |
| `risk/` | Legacy per-module `RiskEngine`/scoring used by the original `decision_engine/` pipeline; kept for backward compatibility alongside the newer `core/risk/`. |
| `visualization/` | Renders the security/correlation graph (`models/security_graph.py`) to a visual format. |
| `analyzers/` | The library of stateless per-response analyzers (headers, cookies, CORS, CSP, forms, JWT, CMS/framework fingerprinting, secrets, etc.) that `scanners/` calls into. |
| `events/` | The scan-time event bus/event type constants (`scan.before`, `analyzer.error`, etc.) used to keep components loosely coupled. |
| `recommendations/` | YAML-defined remediation recommendation text, keyed by finding type. |
| `rules/` | YAML rule definitions (MITRE/OWASP/API/auth/CMS/network/web) that the rule-based decision layer matches findings against. |
| `evidence/` | Sample Linux/Windows evidence fixtures (`permissions.json`, `services.json`, ...) used to exercise `core/privilege/` without a real target machine. |
| `decision_engine/` | The original scan-time `DecisionEngine`/recommendation engine, predating `core/decision/`'s Decision Engine 2.0; still used by `scanners/scanner.py` to build each scan's `decision_report`. |
| `models/` | Shared dataclasses/domain models (findings, targets, assets, risk, posture, graph nodes, etc.) used across the codebase. |

## Reports / evidence

A completed scan or workflow run produces a `reporting.report_model.Report`, saved as
JSON/HTML/PDF (`reporting/`) and, since the database layer landed, also indexed as rows
in the `reports` and `evidence` tables (`database/models/report.py`,
`database/models/evidence.py`) so the dashboard can list and filter them without
re-reading every report file from disk. A running workflow additionally checkpoints its
step-by-step state to `data/workflow/checkpoints/<target>.json` (see `docs/workflow.md`).
