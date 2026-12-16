FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000

WORKDIR /app

# Install dependencies first (better layer caching), then the app. The [ml]
# extra enables the Isolation Forest detector.
COPY pyproject.toml ./
COPY app ./app
RUN pip install --upgrade pip && pip install ".[ml]"

# Migrations and the boot script, so the container can bring its own schema up.
COPY alembic.ini ./
COPY alembic ./alembic
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && useradd --system --uid 10001 --no-create-home argus
USER argus

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=3s --start-period=20s --retries=5 \
    CMD python -c "import os, urllib.request as u; u.urlopen('http://127.0.0.1:%s/api/health' % os.environ.get('PORT', '8000'), timeout=2)"

# Boot: migrate -> sync rules -> ensure admin, then exec the CMD.
ENTRYPOINT ["docker-entrypoint.sh"]
# Binds $PORT (Render sets it; 8000 otherwise). Uvicorn's own proxy-header
# handling is off: the app resolves the client IP itself from TRUSTED_PROXIES
# (app/core/client_ip.py), taking the rightmost X-Forwarded-For entry.
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port \"$PORT\" --no-proxy-headers"]
