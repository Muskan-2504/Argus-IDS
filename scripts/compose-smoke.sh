#!/usr/bin/env bash
# End-to-end smoke test of the Docker stack, run by CI and runnable locally:
#   CREATE_ADMIN_USERNAME=admin CREATE_ADMIN_EMAIL=admin@argus.local \
#   CREATE_ADMIN_PASSWORD=smoke-test-password scripts/compose-smoke.sh
#
# Builds the images, boots the stack, and drives it through the frontend's
# nginx exactly as a browser would: serves the dashboard, logs in as the
# bootstrap admin, opens the live-alert WebSocket through the proxy, replays
# the attack simulator inside the backend container, and checks the alerts
# arrive over REST. Then restarts the backend to prove boot is idempotent.
set -euo pipefail

API="${API_URL:-http://localhost:${FRONTEND_PORT:-8080}}"
: "${CREATE_ADMIN_USERNAME:?set CREATE_ADMIN_USERNAME}"
: "${CREATE_ADMIN_PASSWORD:?set CREATE_ADMIN_PASSWORD}"

compose() { docker compose "$@"; }

step() { printf '\n==> %s\n' "$*"; }

step "Building and starting the stack"
compose up -d --build --wait --wait-timeout 300

step "Dashboard is served"
curl -fsS "$API/" | grep -q '<div id="root">'
curl -fsS "$API/some/client/route" | grep -q '<div id="root">'  # SPA fallback
echo "index.html served (incl. SPA fallback)"

step "Health check through the proxy"
curl -fsS "$API/api/health"
echo

login() {
    curl -fsS -X POST "$API/api/auth/login" \
        --data-urlencode "username=$CREATE_ADMIN_USERNAME" \
        --data-urlencode "password=$CREATE_ADMIN_PASSWORD" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])'
}

step "Logging in as the bootstrap admin"
TOKEN="$(login)"
echo "got a token (${#TOKEN} chars)"

step "Opening the live-alert WebSocket through nginx"
# Runs in the backend container, which has the websockets library, and
# connects to the frontend service so the proxy's Upgrade handling is tested.
compose exec -T -e TOKEN="$TOKEN" backend python - <<'PY'
import asyncio, json, os
import websockets

async def main() -> None:
    url = f"ws://frontend:8080/api/ws/alerts?token={os.environ['TOKEN']}"
    async with websockets.connect(url) as ws:
        frame = json.loads(await asyncio.wait_for(ws.recv(), timeout=10))
        assert frame == {"type": "ready"}, frame
    print("websocket upgraded through nginx and sent 'ready'")

asyncio.run(main())
PY

step "No JWT in any container log"
if compose logs --no-color 2>&1 | grep -q 'token=eyJ'; then
    echo "a WebSocket token was written to the logs" >&2
    exit 1
fi
echo "tokens redacted from nginx and uvicorn logs"

step "Running the attack simulator inside the backend container"
compose exec -T backend python -m app.cli simulate

step "Checking the API reports the simulated alerts"
ALERTS="$(curl -fsS -H "Authorization: Bearer $TOKEN" "$API/api/alerts?limit=500" |
    python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"
echo "alerts visible through the API: $ALERTS"
if [ "$ALERTS" -lt 1 ]; then
    echo "expected at least one alert" >&2
    exit 1
fi

step "Login rate limiting (Redis-backed)"
login_status() {
    curl -s -o /dev/null -w '%{http_code}' -X POST "$API/api/auth/login" \
        --data-urlencode "username=$1" --data-urlencode "password=$2"
}
for _ in 1 2 3 4 5; do
    code="$(login_status smoke-victim wrong-password)"
    [ "$code" = 401 ] || { echo "expected 401, got $code" >&2; exit 1; }
done
code="$(login_status smoke-victim wrong-password)"
[ "$code" = 429 ] || { echo "expected 429 after 5 failures, got $code" >&2; exit 1; }
echo "6th failed login for one username -> 429"

step "Restarting the backend (boot steps must be idempotent)"
compose restart backend
compose up -d --wait --wait-timeout 120
TOKEN="$(login)"
echo "admin still logs in after restart"
code="$(login_status smoke-victim wrong-password)"
[ "$code" = 429 ] || { echo "lock lost on restart (got $code): not in Redis?" >&2; exit 1; }
echo "username lock survived the restart (counters live in Redis)"

step "Demo mode: restart the backend with DEMO_MODE=true"
DEMO_MODE=true compose up -d --wait --wait-timeout 120 backend
curl -fsS "$API/api/health" | grep -q '"demo_mode":true'
echo "health reports demo_mode"

for _ in $(seq 1 30); do
    compose logs backend 2>&1 | grep -q 'demo: simulated' && break
    sleep 1
done
compose logs backend 2>&1 | grep 'demo: simulated' | tail -1 ||
    { echo "the demo scheduler never seeded" >&2; exit 1; }

DEMO_TOKEN="$(curl -fsS -X POST "$API/api/auth/demo" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
ROLE="$(curl -fsS -H "Authorization: Bearer $DEMO_TOKEN" "$API/api/auth/me" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["role"])')"
[ "$ROLE" = viewer ] || { echo "demo login gave role $ROLE" >&2; exit 1; }
echo "demo login -> viewer"

code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $DEMO_TOKEN" \
    -X POST "$API/api/ingest/analyze" -H 'Content-Type: application/json' \
    -d '{"text": "x"}')"
[ "$code" = 403 ] || { echo "demo viewer could ingest ($code)" >&2; exit 1; }
echo "demo viewer cannot ingest (403)"

TOKEN="$(login)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" \
    -X POST "$API/api/maintenance/clear")"
[ "$code" = 403 ] || { echo "clear allowed in demo mode ($code)" >&2; exit 1; }
echo "/maintenance/clear refused for the admin in demo mode (403)"

step "Smoke test passed"
