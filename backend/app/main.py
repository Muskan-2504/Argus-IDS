"""Argus FastAPI application entry point."""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.router import api_router
from app.core import log_redaction
from app.core.config import settings

# Before anything is served: never log the WebSocket's ?token= JWT.
log_redaction.install()

app = FastAPI(
    title=settings.app_name,
    version=__version__,
    description="Argus — real-time intrusion detection platform.",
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

app.include_router(api_router, prefix="/api")


@app.get("/", tags=["system"])
def root() -> dict[str, str]:
    return {
        "name": settings.app_name,
        "version": __version__,
        "docs": "/docs",
        "health": "/api/health",
    }
