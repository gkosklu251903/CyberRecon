# Deployment

CyberRecon can be run three ways: directly with a local Python virtualenv, via Docker
Compose (a multi-service stack), or hardened further for a real production exposure.

## 1. Local Python

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run a scan
python cyberrecon.py scan example.com --all --profile web

# Launch the REST API + web dashboard backend (http://127.0.0.1:8000, docs at /docs)
python cyberrecon.py dashboard
# or the API-first entry point (same app, host/port default from config/api.yaml)
python cyberrecon.py api start
```

By default this runs against SQLite (`data/cyberrecon.db`, created automatically) with
no further setup. To run the React frontend against it in development:

```bash
cd frontend
npm install
npm run dev   # http://127.0.0.1:5173, proxies /backend-api and /ws to the backend above
```

For contributor-oriented setup (linting, tests, `requirements-dev.txt`), see
`CONTRIBUTING.md`.

## 2. Docker Compose

`docker-compose.yml` defines four services:

| Service | Image | Role |
|---|---|---|
| `postgres` | `postgres:16-alpine` | Production persistence backend. Schema is created automatically on the `backend` container's first boot (`database.session.init_db()`'s create-all-if-missing) — no manual migration step for a fresh stack. |
| `backend` | built from the repo `Dockerfile` | The FastAPI dashboard (`dashboard/app.py`), started with `CYBERRECON_ENV=production` and `CYBERRECON_DATABASE_URL` pointed at `postgres`. Exposes port 8000. |
| `frontend` | built from `docker/frontend.Dockerfile` | The built React SPA served by nginx, reverse-proxying `/backend-api` and `/ws` to `backend:8000` (see `frontend/nginx.conf`) — the production equivalent of `vite.config.ts`'s dev-server proxy. Exposes nginx on port 80 internally (mapped to `5173` on the host in the current compose file). |
| `cyberrecon` | same image as `backend` | The original ad-hoc CLI-runner service, unchanged — `docker compose run --rm cyberrecon scan example.com --all --profile web`. |

Setup:

```bash
cp .env.example .env
# edit .env: at minimum set a real POSTGRES_PASSWORD and CYBERRECON_JWT_SECRET

docker compose up -d
```

`.env` supplies:

- `POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD` — used both to initialize the
  `postgres` container and (combined) to build the `backend` service's
  `CYBERRECON_DATABASE_URL`.
- `CYBERRECON_JWT_SECRET` — overrides `config/api.yaml`'s committed dev-default JWT
  secret. Set this to a long random value before exposing the API beyond localhost.

If you pull a change that alters the schema on top of an already-existing Postgres
volume, run the migration inside the running `backend` container:

```bash
docker compose exec backend alembic upgrade head
```

Since Compose service definitions can evolve, treat exact port mappings and volume
paths as documented in `docker-compose.yml` itself as the source of truth; the table
above describes each service's role rather than pinning every detail.

## 3. Production hardening

Beyond just starting the containers:

- **Rotate secrets.** Change `CYBERRECON_JWT_SECRET` to a long random value, and
  replace/rotate every seed user's password in `config/api.yaml`'s `security.users`
  (`admin`/`analyst`/`viewer`, all shipped with the password `changeme`) — these are
  development-only placeholders committed on purpose, not meant for any non-local
  exposure.
- **Use a real managed database.** Point `CYBERRECON_DATABASE_URL` at a managed
  PostgreSQL instance rather than relying on the `postgres` container's default
  credentials for anything beyond local/staging use.
- **Terminate TLS in front of CyberRecon.** Run the stack behind your own
  TLS-terminating reverse proxy (the bundled nginx service only proxies
  `/backend-api`/`/ws` to the backend over plain HTTP internally — it does not itself
  terminate TLS for external traffic).
- **Review `SECURITY.md`** at the repository root for the project's vulnerability
  disclosure process and supported-version policy before any production exposure.
