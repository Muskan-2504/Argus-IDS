"""Application configuration, loaded from environment / `.env`."""

import json
from functools import lru_cache
from pathlib import Path
from typing import Annotated

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# Resolve .env by absolute path (backend/.env) so it is found no matter which
# directory the process is launched from — otherwise a stray CWD silently falls
# back to the production Postgres default below. Missing file is fine; ignored.
_ENV_FILE = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=_ENV_FILE, env_file_encoding="utf-8", extra="ignore")

    app_name: str = "Argus IDS"
    environment: str = "development"
    debug: bool = True

    # Security
    secret_key: str = "change-me-in-production"
    access_token_expire_minutes: int = 60
    jwt_algorithm: str = "HS256"

    # Persistence / cache
    database_url: str = "postgresql+psycopg://argus:argus@localhost:5432/argus"
    redis_url: str = "redis://localhost:6379/0"

    # CORS
    # Browser origins allowed to call the API. Accepts a JSON list or a
    # comma-separated string. Only needed when the dashboard is served from a
    # different origin than the API (the bundled nginx proxies same-origin).
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]

    # Optional enrichment integrations (all graceful — null when unconfigured)
    abuseipdb_api_key: str | None = None
    geoip_db_path: str | None = None  # path to a MaxMind GeoLite2-City .mmdb
    geoip_use_ipapi: bool = False  # opt-in free, key-less geo via ip-api.com
    # Opt-in: mark Tor exit nodes from the Tor Project's bulk list (fetched daily).
    tor_exit_list: bool = False
    tor_exit_list_url: str = "https://check.torproject.org/torbulkexitlist"
    tor_exit_list_refresh_hours: int = Field(default=24, ge=1)
    # Cached enrichment older than this is looked up again.
    enrichment_ttl_days: int = Field(default=7, ge=1)

    # Reverse proxies allowed to report the client IP (see app/core/client_ip.py
    # for the rules, identical to the nginx image's). Empty = trust nobody.
    trusted_proxies: Annotated[list[str], NoDecode] = []
    real_ip_header: str = Field(default="X-Forwarded-For", pattern=r"^[A-Za-z0-9-]+$")
    real_ip_recursive: bool = False

    # Brute-force protection on /api/auth (see app/core/ratelimit.py). Counters
    # live in Redis; RATE_LIMIT_STORAGE_URI overrides REDIS_URL (e.g. memory://).
    rate_limit_storage_uri: str | None = None
    auth_rate_limit_per_ip: str = "20/minute"  # every login/register attempt
    login_rate_limit_per_user: str = "5/15 minutes"  # failed logins per username
    agent_rate_limit_per_key: str = "120/minute"  # ingest-agent batches per key

    # Public demo: read-only login (POST /api/auth/demo), the attack simulator
    # on a schedule, a nightly data reset, and /maintenance/clear disabled.
    demo_mode: bool = False
    demo_username: str = "demo"
    demo_simulate_interval_minutes: int = Field(default=15, ge=1, le=1440)
    demo_reset_hour_utc: int = Field(default=3, ge=0, le=23)
    # Demo visitors may scan log samples on the Analyze page. Each scan writes
    # alerts, so it is capped per client IP, across the whole site, and by size.
    demo_analyze_rate_limit_per_ip: str = "10/10 minutes"
    demo_analyze_rate_limit_global: str = "300/hour"
    demo_analyze_max_lines: int = Field(default=200, ge=1)

    # Bootstrap admin, created on container boot by `app.cli ensure-admin` if
    # all three are set and the username doesn't exist yet. Never overwritten.
    create_admin_username: str | None = None
    create_admin_email: str | None = None
    create_admin_password: str | None = None

    @field_validator("database_url")
    @classmethod
    def _psycopg_driver(cls, value: str) -> str:
        # Hosted Postgres (Neon, Render, Heroku) hands out postgres:// or
        # postgresql:// URLs, which SQLAlchemy maps to psycopg2; we ship
        # psycopg 3, so name the driver explicitly.
        for prefix in ("postgres://", "postgresql://"):
            if value.startswith(prefix):
                return "postgresql+psycopg://" + value[len(prefix) :]
        return value

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _parse_proxies(cls, value: object) -> object:
        if isinstance(value, str):
            value = value.replace(",", " ").split()
        return value

    @field_validator("trusted_proxies")
    @classmethod
    def _validate_proxies(cls, value: list[str]) -> list[str]:
        from app.core.client_ip import parse_networks

        parse_networks(value)  # ValueError on anything that isn't an IP/CIDR
        return value

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _parse_origins(cls, value: object) -> object:
        if isinstance(value, str):
            text = value.strip()
            if text.startswith("["):
                return json.loads(text)
            return [o.strip().rstrip("/") for o in text.split(",") if o.strip()]
        return value


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
