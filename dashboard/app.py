from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

from dashboard import store
from dashboard.routes import api_router, page_router, ws_router

STATIC_DIR = Path(__file__).resolve().parent / "static"


@asynccontextmanager
async def lifespan(app: FastAPI):
    store.init_db()
    yield


app = FastAPI(
    title="CyberRecon Dashboard", description="Web dashboard for CyberRecon scans.", lifespan=lifespan
)

app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
app.include_router(page_router)
app.include_router(api_router)
app.include_router(ws_router)


def run(host: str = "127.0.0.1", port: int = 8000, reload: bool = False) -> None:
    import uvicorn

    uvicorn.run("dashboard.app:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    run()
