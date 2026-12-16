"""Argus FastAPI application entry point."""

import asyncio
import contextlib
import logging
from collections.abc import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.router import api_router
from app.core import log_redaction
from app.core.client_ip import TrustedProxyMiddleware, parse_networks
from app.core.config import settings

# Before anything is served: never log the WebSocket's ?token= JWT.
log_redaction.install()

# Uvicorn only configures its own loggers; give ours a handler so INFO lines
# (e.g. the demo scheduler's) reach the container log.
_app_logger = logging.getLogger("app")
if not _app_logger.handlers:
    _handler = logging.StreamHandler()
    _handler.setFormatter(logging.Formatter("%(levelname)s:     %(name)s - %(message)s"))
    _app_logger.addHandler(_handler)
    _app_logger.setLevel(logging.INFO)


@contextlib.asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Start the demo scheduler in DEMO_MODE; stop it on shutdown."""
    task: asyncio.Task[None] | None = None
    if settings.demo_mode:
        from app.demo import run_demo_scheduler

        task = asyncio.create_task(run_demo_scheduler())
    yield
    if task is not None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title=settings.app_name,
    version=__version__,
    description="Argus — real-time intrusion detection platform.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    # Auth is a bearer token in a header, never a cookie, so credentialed
    # CORS isn't needed; leaving it off also forbids wildcard-origin abuse.
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)

# Outermost, so everything downstream sees the resolved client IP.
app.add_middleware(
    TrustedProxyMiddleware,
    trusted=parse_networks(settings.trusted_proxies),
    header=settings.real_ip_header,
    recursive=settings.real_ip_recursive,
)

app.include_router(api_router, prefix="/api")


@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    return {
        "name": settings.app_name,
        "version": __version__,
        "docs": "/docs",
        "health": "/api/health",
    }
