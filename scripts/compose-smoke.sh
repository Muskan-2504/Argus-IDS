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

# Substring test on captured output. Never pipe into `grep -q` here: under
# pipefail, grep exiting at the first match SIGPIPEs the writer and the
# pipeline reports failure even though the text was found.
contains() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }
backend_logs() { compose logs --no-color backend 2>&1; }
count_in_backend_logs() { backend_logs | grep -c "$1" || true; }

step "Building and starting the stack"
compose up -d --build --wait --wait-timeout 300

step "Dashboard is served"
contains "$(curl -fsS "$API/")" '<div id="root">' || { echo "no SPA shell at /" >&2; exit 1; }
contains "$(curl -fsS "$API/some/client/route")" '<div id="root">' ||  # SPA fallback
    { echo "no SPA fallback" >&2; exit 1; }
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
if contains "$(compose logs --no-color 2>&1)" 'token=eyJ'; then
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

step "Ingest agent: key from the CLI, mixed formats past blank lines"
AGENT_DIR="$(mktemp -d)"
trap 'rm -rf "$AGENT_DIR"' EXIT
AGENT_KEY="$(compose exec -T backend python -m app.cli create-ingest-key --source smoke-host 2>/dev/null)"
contains "$AGENT_KEY" 'argus_' || { echo "create-ingest-key printed no key" >&2; exit 1; }
cat >"$AGENT_DIR/mixed.log" <<'LOG'
Oct 10 13:55:30 web sshd[1234]: Failed password for root from 203.0.113.5 port 22 ssh2
Oct 10 13:55:31 web sshd[1234]: Failed password for root from 203.0.113.5 port 22 ssh2

198.51.100.9 - - [10/Oct/2024:13:55:40 +0000] "GET /items?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 200 512 "-" "curl"

{"timestamp":"2024-10-10T13:55:42+0000","event_type":"alert","src_ip":"192.0.2.7","dest_ip":"10.0.0.1","dest_port":22,"proto":"TCP"}
LOG
agent() {
    ARGUS_URL="$API" ARGUS_API_KEY="$1" python3 agent/argus_agent.py \
        --state "$AGENT_DIR/state.json" "${@:2}" "$AGENT_DIR/mixed.log"
}
out="$(agent "$AGENT_KEY" --once 2>&1)"
echo "$out"
contains "$out" 'sent 4 lines: 4 parsed' || { echo "agent batch not fully parsed" >&2; exit 1; }

step "Ingest agent: follows the file and resumes from its saved position"
# Started directly (not via the function) so $! is the agent and gets the SIGTERM.
ARGUS_URL="$API" ARGUS_API_KEY="$AGENT_KEY" python3 agent/argus_agent.py \
    --state "$AGENT_DIR/state.json" --poll-interval 0.2 --flush-interval 0.2 \
    "$AGENT_DIR/mixed.log" >"$AGENT_DIR/follow.out" 2>&1 &
AGENT_PID=$!
sleep 1
echo "Oct 10 13:56:00 web sshd[1234]: Failed password for admin from 203.0.113.6 port 22 ssh2" \
    >>"$AGENT_DIR/mixed.log"
for _ in $(seq 1 50); do
    contains "$(cat "$AGENT_DIR/follow.out")" 'sent 1 lines' && break
    sleep 0.2
done
kill -TERM "$AGENT_PID"
wait "$AGENT_PID"
cat "$AGENT_DIR/follow.out"
contains "$(cat "$AGENT_DIR/follow.out")" 'sent 1 lines: 1 parsed' ||
    { echo "agent did not ship the appended line" >&2; exit 1; }
if contains "$(cat "$AGENT_DIR/follow.out")" 'sent 4 lines'; then
    echo "agent re-sent lines it had already delivered" >&2
    exit 1
fi

step "Ingest agent: an admin-issued key stops working once revoked"
issued="$(curl -fsS -X POST "$API/api/sources" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/json' -d '{"name":"smoke-revoked"}')"
read -r SRC_ID KEY_ID API_KEY < <(printf '%s' "$issued" | python3 -c \
    'import json,sys; d=json.load(sys.stdin); print(d["source"]["id"], d["key"]["id"], d["api_key"])')
curl -fsS -o /dev/null -X DELETE -H "Authorization: Bearer $TOKEN" \
    "$API/api/sources/$SRC_ID/keys/$KEY_ID"
rm -f "$AGENT_DIR/state.json"
status=0
agent "$API_KEY" --once >/dev/null 2>&1 || status=$?
[ "$status" = 2 ] || { echo "revoked key: expected exit 2, got $status" >&2; exit 1; }
echo "revoked key -> agent exits 2"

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
contains "$(curl -fsS "$API/api/health")" '"demo_mode":true' ||
    { echo "health doesn't report demo_mode" >&2; exit 1; }
echo "health reports demo_mode"

for _ in $(seq 1 30); do
    contains "$(backend_logs)" 'demo: simulated' && break
    sleep 1
done
contains "$(backend_logs)" 'demo: simulated' ||
    { echo "the demo scheduler never seeded" >&2; exit 1; }
echo "demo scheduler seeded on boot"
contains "$(backend_logs)" 'demo: reset cleared' ||
    { echo "first demo boot (no reset recorded) didn't catch up" >&2; exit 1; }
echo "first demo boot caught up on the reset (none recorded yet)"

# Pretend the instance slept through the nightly reset: backdate it 2 days.
compose exec -T db psql -U argus -qtA -c \
    "UPDATE system_state SET value = to_char((now() - interval '2 days') AT TIME ZONE 'UTC',
     'YYYY-MM-DD\"T\"HH24:MI:SS\"+00:00\"') WHERE key = 'demo.last_reset'"
resets_before="$(count_in_backend_logs 'demo: reset cleared')"
scans_before="$(count_in_backend_logs 'demo: anomaly scan raised')"
compose restart backend >/dev/null 2>&1
DEMO_MODE=true compose up -d --wait --wait-timeout 120 backend  # keep demo mode
for _ in $(seq 1 30); do
    [ "$(count_in_backend_logs 'demo: reset cleared')" -gt "$resets_before" ] && break
    sleep 1
done
[ "$(count_in_backend_logs 'demo: reset cleared')" -gt "$resets_before" ] ||
    { echo "waking 2 days after the last reset didn't catch up" >&2; exit 1; }
echo "woke 2 days after the last reset -> reset ran on startup"

# Each demo round ends with an anomaly scan: the statistical and ML detectors
# must raise alerts on the simulated traffic (Isolation Forest needs >= 8 IPs).
anomaly_titles() {
    curl -fsS -H "Authorization: Bearer $TOKEN" "$API/api/alerts?limit=500" |
        python3 -c 'import json,sys
t = [a["title"] for a in json.load(sys.stdin)]
print(sum(x.startswith("Anomalous Request Rate") for x in t),
      sum(x.startswith("ML Behavioral Outlier") for x in t))'
}
for _ in $(seq 1 60); do
    [ "$(count_in_backend_logs 'demo: anomaly scan raised')" -gt "$scans_before" ] && break
    sleep 1
done
read -r RATE ML < <(anomaly_titles)
echo "demo anomaly alerts: rate_anomaly=$RATE ml_outlier=$ML"
[ "$RATE" -ge 1 ] && [ "$ML" -ge 1 ] ||
    { echo "the demo round raised no statistical/ML anomaly alerts" >&2; exit 1; }

DEMO_TOKEN="$(curl -fsS -X POST "$API/api/auth/demo" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
ROLE="$(curl -fsS -H "Authorization: Bearer $DEMO_TOKEN" "$API/api/auth/me" |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["role"])')"
[ "$ROLE" = viewer ] || { echo "demo login gave role $ROLE" >&2; exit 1; }
echo "demo login -> viewer"

# The demo visitor may scan samples on Analyze Logs, but not bulk-ingest.
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $DEMO_TOKEN" \
    -X POST "$API/api/ingest/analyze" -H 'Content-Type: application/json' \
    -d '{"text": "x"}')"
[ "$code" = 200 ] || { echo "demo viewer could not scan a sample ($code)" >&2; exit 1; }
echo "demo viewer can scan a sample (200)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $DEMO_TOKEN" \
    -X POST "$API/api/ingest" -H 'Content-Type: application/json' \
    -d '{"lines": ["x"], "source_type": "auth_log"}')"
[ "$code" = 403 ] || { echo "demo viewer could ingest ($code)" >&2; exit 1; }
echo "demo viewer cannot ingest (403)"

TOKEN="$(login)"
code="$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $TOKEN" \
    -X POST "$API/api/maintenance/clear")"
[ "$code" = 403 ] || { echo "clear allowed in demo mode ($code)" >&2; exit 1; }
echo "/maintenance/clear refused for the admin in demo mode (403)"

step "Client IP: spoofed X-Forwarded-For is ignored by default"
# Which address the API logs for a uniquely tagged request.
seen_ip() {
    compose logs backend 2>&1 | grep "probe=$1 " | tail -1 |
        sed -E 's/.*INFO: +([^ ]+):[0-9]+ - .*/\1/'
}
curl -fsS -o /dev/null -H 'X-Forwarded-For: 6.6.6.6' "$API/api/health?probe=edge"
sleep 1
ip="$(seen_ip edge)"
[ -n "$ip" ] && [ "$ip" != 6.6.6.6 ] || { echo "spoofed IP reached the API ($ip)" >&2; exit 1; }
echo "API saw the TCP peer $ip, not the spoofed 6.6.6.6"

step "Client IP: TRUSTED_PROXIES honours the proxy's X-Forwarded-For"
# Requests from the host reach nginx via the Docker bridge (172.16.0.0/12),
# which stands in for Render/Caddy here.
TRUSTED_PROXIES=172.16.0.0/12 compose up -d --wait --wait-timeout 120 frontend
curl -fsS -o /dev/null -H 'X-Forwarded-For: 203.0.113.77' "$API/api/health?probe=trusted"
# A client-forged entry on the left loses: only the proxy's own (last) entry counts.
curl -fsS -o /dev/null -H 'X-Forwarded-For: 6.6.6.6, 203.0.113.88' "$API/api/health?probe=forged"
sleep 1
[ "$(seen_ip trusted)" = 203.0.113.77 ] || { echo "trusted proxy IP ignored" >&2; exit 1; }
[ "$(seen_ip forged)" = 203.0.113.88 ] || { echo "leftmost forged IP won" >&2; exit 1; }
echo "API saw 203.0.113.77, and 203.0.113.88 (not the forged 6.6.6.6)"

if TRUSTED_PROXIES='10.0.0.0/8; deny all' compose run --rm --no-deps -T frontend >/dev/null 2>&1; then
    echo "frontend started with an invalid TRUSTED_PROXIES" >&2
    exit 1
fi
echo "invalid TRUSTED_PROXIES refuses to start"
compose up -d --wait --wait-timeout 120 frontend  # back to the default

step "Client IP: the API applies the same rule without nginx"
# Straight to the API port (as on Render, where no nginx fronts it). The host
# reaches it via the Docker bridge, which the API trusts in this compose file,
# so it takes the rightmost entry and the forged leftmost one loses.
curl -fsS -o /dev/null -H 'X-Forwarded-For: 6.6.6.6, 203.0.113.99' \
    "http://localhost:${API_PORT:-8000}/api/health?probe=direct"
sleep 1
[ "$(seen_ip direct)" = 203.0.113.99 ] || { echo "API took the wrong hop: $(seen_ip direct)" >&2; exit 1; }
echo "API saw 203.0.113.99 (rightmost), not the forged 6.6.6.6"

step "Smoke test passed"
