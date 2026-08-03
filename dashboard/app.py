"""Ders 47's REST API & Web Dashboard Backend - the FastAPI app itself.

    Client (CLI / React / Mobile) -> HTTPS REST API -> FastAPI Backend
        -> Workflow Engine / Plugin Manager / Cluster Manager -> CyberRecon Core
        -> Reports / Evidence

Same process, same port as the pre-Ders-47 dashboard (item 22's whole point: a future
frontend only ever needs this one HTTP surface, never a rewrite) - this ders adds
item 14's middleware, item 15's standard error handling, item 4's JWT auth, and the new
workflow/cluster/system/health/reports/plugins-management routers alongside the
pre-existing scan/pages/legacy ones, all unchanged in behavior.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from dashboard import store
from dashboard.config import load_api_config
from dashboard.exceptions import register_exception_handlers
from dashboard.middleware import RequestContextMiddleware
from dashboard.routers import (
    auth,
    cluster,
    evidence,
    health,
    legacy,
    pages,
    plugins,
    reports,
    scan,
    system,
    workflow,
)
from dashboard.routers.health import API_VERSION
from dashboard.services import cluster_service

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init_db()
    yield
    cluster_service.stop_cluster()


config = load_api_config()
docs_enabled = config.get("docs", {}).get("enabled", True)

app = FastAPI(
    title="CyberRecon API",
    description="REST API & Web Dashboard Backend for CyberRecon scans, workflows, plugins, and clusters.",
    version=API_VERSION,
    lifespan=lifespan,
    docs_url="/docs" if docs_enabled else None,
    redoc_url="/redoc" if docs_enabled else None,
)

app.add_middleware(RequestContextMiddleware, logging_enabled=config.get("logging", {}).get("enabled", True))
register_exception_handlers(app)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

# Item 1's routers/ layout - health/auth first (no dependency on anything else), then
# the pre-existing UI-facing surface (pages/scan/legacy, unchanged behavior), then the
# genuinely new management surface this ders adds (workflow/plugins/cluster/system).
app.include_router(health.router)
app.include_router(auth.router)
app.include_router(pages.page_router)
app.include_router(pages.ws_router)
app.include_router(scan.router)
app.include_router(legacy.router)
app.include_router(workflow.router)
app.include_router(reports.router)
app.include_router(evidence.router)
app.include_router(plugins.router)
app.include_router(cluster.router)
app.include_router(system.router)


def run(host: str = "127.0.0.1", port: int = 8000, reload: bool = False) -> None:
    import uvicorn

    uvicorn.run("dashboard.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    run()
