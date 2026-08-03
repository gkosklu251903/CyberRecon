# REST API

CyberRecon's REST API is a FastAPI application assembled in `dashboard/app.py`. Every
router lives under `dashboard/routers/`, and is included with its own prefix. Interactive
docs are served at **`/docs`** (Swagger UI) and `/redoc`, toggled by `config/api.yaml`'s
`docs.enabled` (`true` by default; set to `false` to hide them, e.g. in production).

## Authentication

Two auth mechanisms are supported, both resolved by `dashboard/dependencies.get_current_user`:

1. **JWT Bearer token** (primary path) — `POST /auth/login` with a JSON body:

   ```json
   {"username": "admin", "password": "changeme"}
   ```

   returns a `StandardResponse` wrapping:

   ```json
   {"access_token": "<jwt>", "token_type": "bearer", "role": "ADMIN"}
   ```

   (shape defined by `dashboard/schemas/auth.py`'s `TokenResponse`). Send the token on
   every subsequent request:

   ```
   Authorization: Bearer <jwt>
   ```

   Tokens are HS256-signed (`dashboard/security/jwt.py`), carry `sub` (username) and
   `role` claims, and expire after `security.jwt.access_token_expire_minutes` (60 by
   default, `config/api.yaml`).

2. **API key** (optional, machine-to-machine) — send `X-API-Key: <key>`. Disabled by
   default (`security.api_keys.enabled: false` in `config/api.yaml`); each configured key
   maps to a role.

### Roles

`dashboard/security/roles.py` defines three roles, ranked from most to least privileged:

| Role | Rank |
|---|---|
| `ADMIN` | 0 (highest) |
| `ANALYST` | 1 |
| `VIEWER` | 2 (lowest) |

`require_role(minimum)` (`dashboard/dependencies.py`) gates a route to users whose role
is at least as privileged as `minimum` (`has_at_least`). `GET /auth/me` returns the
current user's identity/role for whatever token/API key was presented.

### Seed users

`config/api.yaml` ships three development-only seed accounts (`security.users`), all
with the password **`changeme`**:

| Username | Role |
|---|---|
| `admin` | ADMIN |
| `analyst` | ANALYST |
| `viewer` | VIEWER |

These, and the default JWT `secret_key`, are dev-only placeholders committed to the
repo on purpose (like a fresh framework's default secret). Rotate every seed password
and override `secret_key` via the `CYBERRECON_JWT_SECRET` environment variable before
exposing the API beyond localhost — see `docs/deployment.md`.

## Routers

### `dashboard/routers/health.py` — no prefix

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/health` | Liveness check (`{"status": "ok", "version": ...}`). | None (public by design) |

### `dashboard/routers/auth.py` — prefix `/auth`

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/auth/login` | Authenticate, returns a JWT + role. | None |
| GET | `/auth/me` | Current authenticated user's username/role. | Any authenticated user |

### `dashboard/routers/scan.py` — prefix `/api`

Pre-existing UI-facing surface, unchanged from before the dashboard/REST split; left
open (no auth) since it backs the existing dashboard UI's own `fetch()` calls.

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/api/scan` | Create/start a scan (202 Accepted). | None |
| GET | `/api/scans` | List scans, optional `?q=` search. | None |
| GET | `/api/scan/{scan_id}` | Get one scan's details. | None |
| DELETE | `/api/scan/{scan_id}` | Delete a scan. | None |

### `dashboard/routers/legacy.py` — prefix `/api`

The rest of the original `/api/*` surface, moved unchanged from the pre-router monolith.
Left open (no auth) for the same reason as `scan.py`.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/api/stats` | Dashboard summary stats. | None |
| GET | `/api/history/{target}` | Risk-trend + new/resolved/persistent findings for a target. | None |
| GET | `/api/posture/{target}` | Posture score/grade history + trend for a target. | None |
| GET | `/api/scan/{scan_id}/correlation` | Asset-correlation breakdown from that scan's saved report. | None |
| GET | `/api/plugins` | Read-only plugin listing (original, pre-`/plugins` surface). | None |
| GET | `/api/settings` | Get dashboard settings. | None |
| POST | `/api/settings` | Update dashboard settings. | None |
| GET | `/api/scan/{scan_id}/report/{fmt}` | Download/view a scan's report in `json`/`html`/`pdf`. | None |

### `dashboard/routers/workflow.py` — prefix `/workflow`

A new HTTP face on `core/workflow/workflow_manager.WorkflowManager`.

| Method | Path | Description | Auth |
|---|---|---|---|
| POST | `/workflow/run` | Start a workflow run for a target. | ANALYST+ |
| GET | `/workflow/status` | Get the checkpointed status for a target (`?target=`). | VIEWER+ |
| POST | `/workflow/resume` | Resume a checkpointed run. | ANALYST+ |
| POST | `/workflow/cancel` | Request cancellation of an in-flight run. | ANALYST+ |

### `dashboard/routers/reports.py` — prefix `/reports`

A new top-level report surface, distinct from the pre-existing `/api/scan/{id}/report/{fmt}`.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/reports` | List reports. | VIEWER+ |
| GET | `/reports/{report_id}` | Get one report's metadata. | VIEWER+ |
| GET | `/reports/{report_id}/download` | Download a report file (`?fmt=json\|html\|pdf`). | VIEWER+ (router-level dependency) |

### `dashboard/routers/evidence.py` — prefix `/evidence`

Backed by the `evidence` table (`database/models/evidence.py`), replacing the earlier
client-side "download every report.json" workaround.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/evidence` | List evidence rows, optional `?type=&severity=&scan_id=` filters. | VIEWER+ |

### `dashboard/routers/plugins.py` — prefix `/plugins`

A new management surface alongside the read-only `/api/plugins`; enable/disable are new
capability gated at ANALYST+.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/plugins` | List discovered plugins. | VIEWER+ |
| GET | `/plugins/{name}` | Get one plugin's metadata. | VIEWER+ |
| POST | `/plugins/enable?name=` | Enable a plugin (persists across restarts). | ANALYST+ |
| POST | `/plugins/disable?name=` | Disable a plugin (persists across restarts). | ANALYST+ |

### `dashboard/routers/cluster.py` — prefix `/cluster`

An HTTP face on `core/distributed/coordinator.Coordinator`.

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/cluster/status` | Cluster-wide status. | VIEWER+ |
| GET | `/cluster/workers` | List worker nodes. | VIEWER+ |
| POST | `/cluster/restart-worker` | Restart a worker node (`node_id` in body). | ADMIN |

### `dashboard/routers/system.py` — prefix `/system`

Every route requires at least VIEWER (router-level dependency); `/system/config` is
further restricted to ADMIN and deliberately excludes `config/api.yaml`'s `security`
section (secrets, password hashes, API keys).

| Method | Path | Description | Auth |
|---|---|---|---|
| GET | `/system/info` | Python/platform/CyberRecon/API version info. | VIEWER+ |
| GET | `/system/version` | CyberRecon + API version only. | VIEWER+ |
| GET | `/system/config` | Non-sensitive effective configuration (scan, plugins, logging, workflow, distributed). | ADMIN |

## Response shape

Most routers (everything except the legacy `/api/*` and `scan.py` surfaces) return a
`StandardResponse` (`dashboard/schemas/common.py`):

```json
{
  "status": "success",
  "message": "optional message",
  "data": { "...": "..." },
  "metadata": { "count": 3 }
}
```

Errors (validation failures, auth/permission failures, not-found, unhandled exceptions)
are turned into a matching `ErrorResponse` shape by the handlers registered in
`dashboard/exceptions.py`:

```json
{"error": "ValidationError", "message": "Invalid target", "request_id": "..."}
```
