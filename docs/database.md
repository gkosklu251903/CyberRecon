# Database & Persistence Layer

`database/` is the shared SQLAlchemy 2.x + Alembic persistence layer used by both the
CLI and the FastAPI dashboard. `dashboard/store.py` (the older raw-sqlite3 helper) now
delegates evidence/plugin/workflow persistence to this layer instead of owning its own
schema.

## Connection resolution (`database/session.py`)

`resolve_database_url()` picks the database URL with this precedence:

1. **`CYBERRECON_DATABASE_URL`** environment variable — if set, used as-is, overriding
   everything below. This is the highest-precedence override for any deployment
   (container, CI, ...), the same role `CYBERRECON_JWT_SECRET` plays for
   `config/api.yaml`.
2. **`config/database.yaml`'s `database:` section** — PostgreSQL, only consulted when
   the `CYBERRECON_ENV` environment variable is set to `production`.
3. **`config/database.yaml`'s `development:` section** — SQLite, the default (used
   whenever `CYBERRECON_ENV` is unset or anything other than `production`). Its `path`
   (`data/cyberrecon.db` by default) is resolved relative to the repository root if not
   already absolute, and its parent directory is created automatically.

```yaml
# config/database.yaml
database:            # production/staging - only read when CYBERRECON_ENV=production
  driver: postgresql
  host: localhost
  port: 5432
  name: cyberrecon
  user: cyberrecon
  password: change_me
  pool_size: 5
  max_overflow: 10

development:          # default - SQLite, zero setup
  driver: sqlite
  path: data/cyberrecon.db

seed:
  admin_username: admin
```

A missing config file or key degrades to Python defaults rather than raising, the same
resilience convention every other CyberRecon config loader follows.

`get_engine()`/`get_session_factory()` cache a process-wide `Engine` and
`sessionmaker`; SQLite connections get `check_same_thread=False` since FastAPI's
threadpool-backed sync routes may hand a request to any worker thread (the ORM
`Session` itself, not the raw connection, still isolates each request's work).
`session_scope()` is the context manager every `database/services/*.py` function opens
its session through: it commits on a clean exit, rolls back and re-raises on any
exception, and always closes. `get_db()` is its FastAPI-`Depends()`-compatible form.

## Models (`database/models/`)

| Model | Table | Purpose |
|---|---|---|
| `Evidence` | `evidence` | Real persistence for what `models/evidence.Evidence` / `core/ctf/evidence_manager.EvidenceManager` build per-scan — previously only ever written into that scan's `report.json`. `type`/`severity`/`confidence` are real, indexed columns (matching the filters the Evidence dashboard page offers); everything else lives in a JSON `details` column. |
| `Report` | `reports` | One row per (scan, format) — the persistent catalog a "report history" view reads from, written alongside the existing per-scan `report_{json,html,pdf}_path` columns on `Scan`. |
| `Scan` | `scans` | The persistent replacement for `dashboard/store.py`'s original raw-sqlite3 `scans` table — same rows/meaning, now behind the ORM/repository/service layers. |
| `Target` | `targets` | The distinct hosts CyberRecon has ever been asked to scan, one row per host regardless of scan count. |
| `Task` | `tasks` | Persistence for `models/task.Task` (the distributed scan engine's unit of work), which today still only lives in-memory on a `core/distributed/task_queue.TaskQueue` — this table exists so a persistent task history is possible without a later schema change, but is not yet written to by `core/distributed/`. |
| `User` | `users` | A queryable, restart-surviving record of who exists, seeded from `config/api.yaml`'s `security.users` list. The JWT login flow itself keeps authenticating against that YAML via `dashboard/security/users.py`, unchanged — this table and the YAML are expected to always agree, not diverge. |
| `Workflow` | `workflows` | A persistent, queryable history of workflow runs alongside `core/workflow/`'s own on-disk JSON checkpoints (which remain the live source of truth for a *running* workflow's step state). `id="default"` is a seeded, empty `NOT_STARTED` template row (no target) so a dashboard has something to render before any real workflow has run. |
| `Plugin` | `plugins` | Persistent enable/disable state — see `docs/plugin_sdk.md`'s "Enable/disable lifecycle" section. |

## Schema creation vs. migrations

- **`init_db()`** (`database/session.py`) runs `Base.metadata.create_all(...)` — creates
  every table registered on `Base.metadata` if it doesn't already exist. This runs on
  every API boot (`dashboard/app.py`'s lifespan handler) and is safe for a fresh
  install: it never alters an existing table.
- **Schema changes to an already-existing database** go through Alembic instead.
  `database/migrations/env.py` sets `sqlalchemy.url` at runtime from
  `resolve_database_url()` (confirmed: it does **not** hardcode a URL in `alembic.ini` —
  `alembic.ini`'s own `sqlalchemy.url` is deliberately left blank so no real credentials
  are ever committed) and points `target_metadata` at `Base.metadata` (importing
  `database.models` first as an import-time side effect, so every model is registered
  for `--autogenerate` to diff against). `alembic.ini`'s `script_location` is
  `database/migrations`, and it must be run from the repository root
  (`prepend_sys_path = .`). The existing baseline migration is
  `database/migrations/versions/2a079aeaab97_initial_schema.py`. A schema change is
  applied the standard Alembic way:

  ```bash
  alembic upgrade head
  ```

## Seeding (`database/seed.py`)

`run_seed()` is re-runnable (create-or-update, never duplicates a row) and performs
three steps:

1. `seed_admin_user()` — mirrors `config/api.yaml`'s ADMIN user entry into the `users`
   table.
2. `seed_default_workflow()` — creates the `id="default"` empty workflow template row
   if it doesn't already exist.
3. `seed_plugin_settings()` — syncs the `plugins` table's catalog from a fresh
   `PluginManager`'s discovery.

```bash
python -m database.seed
```
