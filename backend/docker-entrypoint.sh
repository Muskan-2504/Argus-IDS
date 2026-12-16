#!/bin/sh
# Bring the database to a ready state, then hand off to the container command.
# Every step is idempotent, so restarts and redeploys are safe.
set -e

if [ "${ARGUS_SKIP_BOOTSTRAP:-false}" != "true" ]; then
    echo "argus: applying database migrations"
    alembic upgrade head
    echo "argus: syncing detection rules"
    python -m app.cli sync-rules
    echo "argus: ensuring bootstrap admin"
    python -m app.cli ensure-admin
fi

exec "$@"
