# Argus — The Intrusion Detection System

> Argus Panoptes, the all-seeing hundred-eyed guardian of Greek myth — a fitting name for a system whose job is to watch everything and miss nothing.

Argus is a real-time intrusion-detection platform: it ingests real log data, runs it through a layered detection engine (signature rules + statistical anomaly detection + machine learning), maps findings to the **MITRE ATT&CK** framework, enriches source IPs with geolocation and threat-intel, and streams scored alerts to a live analyst dashboard.

[![CI](https://github.com/Muskan-2504/Argus-IDS/actions/workflows/ci.yml/badge.svg)](https://github.com/Muskan-2504/Argus-IDS/actions/workflows/ci.yml)

**▶ [Demo guide + test logs → `docs/DEMO.md`](docs/DEMO.md)** — launch it, replay a full attack playbook with `python -m app.cli simulate`, and paste logs to watch detections fire.

## Highlights

- **Layered detection** — Sigma-style signature rules **+** statistical (leave-one-out z-score) **+** ML (Isolation Forest) anomaly detection, every finding mapped to **MITRE ATT&CK** and risk-scored 0–100.
- **Reads any log format** — Linux `auth.log`, nginx/Apache, Suricata EVE JSON, or something it has never seen: a generic extractor pulls IPs, ports, paths and auth outcomes out of JSON, `key=value`, or free text.
- **Continuous ingest** — a dependency-free [agent](agent/) follows log files (rotation-safe, at-least-once) or a syslog pipe and ships them with a per-source API key; one stream can mix formats.
- **Real-time** — alerts stream to a React/TypeScript dashboard over a WebSocket the instant detection fires.
- **Closes the analyst loop** — flag an alert a false positive and the engine suppresses that rule + source IP; a tuning report surfaces the noisiest rules.
- **Attack simulator** — `python -m app.cli simulate` replays brute-force, SQLi, port-scan, and DoS traffic through the real pipeline (and doubles as an end-to-end detection check).
- **Secure by default** — Argon2id hashing, JWT + RBAC, fully parameterized queries, Redis-backed login rate limiting. Automated tests and an end-to-end Docker smoke test run on every push.

---

## Origin — this is a ground-up rebuild

Argus began life as a 3rd-semester **DBMS Laboratory mini-project** (*"Intrusion Detection System"*, Oct 2024) by **Muskan Gupta**. That original version — preserved verbatim under [`docs/legacy/`](docs/legacy/) — was a learning prototype: detection was a handful of hard-coded line-count heuristics running in browser JavaScript, the PHP/MySQL backend was never actually wired to the frontend, "authentication" only toggled a `<div>`, and every database query was vulnerable to SQL injection.

**Argus is a complete rebuild**, not a patch. It keeps the original's *intent* — detect common network attacks, explain them, visualize them — and delivers it properly: a connected pipeline, a real detection engine, secure-by-default code, and the features the original report only claimed. See [`docs/legacy/README.md`](docs/legacy/README.md) for the full before/after.

---

## Architecture

```mermaid
flowchart LR
    subgraph Sources
      A1[auth.log]
      A2[nginx / apache]
      A3[suricata json]
      A4[attack simulator]
    end
    subgraph Engine["Detection Engine (FastAPI / Python)"]
      I[Ingest] --> N[Normalize] --> E[Enrich<br/>GeoIP + AbuseIPDB]
      E --> D[Detect<br/>Rules + Stats + ML]
      D --> S[Score + MITRE map]
      S --> P[(PostgreSQL)]
      S --> R[(Redis pub/sub)]
    end
    subgraph Dashboard["Dashboard (React / TS)"]
      F1[Live alert feed]
      F2[Time-series charts]
      F3[Triage: ack / resolve / FP]
    end
    Sources --> I
    R -->|WebSocket| Dashboard
    P --> Dashboard
```

## Tech stack

| Layer | Technology |
|---|---|
| Detection + API | Python 3.12+, FastAPI, Pydantic v2 |
| Database | PostgreSQL 16, SQLAlchemy 2.0, Alembic |
| Cache / real-time | Redis (rate-limit windows, alert pub/sub) |
| Auth | OAuth2 + JWT, Argon2id hashing, RBAC |
| ML / stats | scikit-learn (Isolation Forest), sliding-window + z-score |
| Detection content | Sigma-style YAML rules, MITRE ATT&CK mapping |
| Enrichment | MaxMind GeoLite2, AbuseIPDB |
| Frontend | React, TypeScript, Vite, Tailwind, Chart.js |
| Quality / DevOps | pytest, ruff, mypy, Docker, GitHub Actions |

## Quickstart

```bash
cp .env.example .env          # set SECRET_KEY and the CREATE_ADMIN_* values
docker compose up --build

# Dashboard:  http://localhost:8080   (nginx; proxies /api + the WebSocket)
# Swagger UI: http://localhost:8000/docs   (API, bound to localhost only)
```

On boot the backend container applies migrations (`alembic upgrade head`),
syncs the detection rules, and creates the admin from `CREATE_ADMIN_*` if that
username doesn't exist yet. Every step is idempotent, so restarts are safe. To
fill the dashboard, replay an attack playbook inside the running stack:

```bash
docker compose exec backend python -m app.cli simulate
```

CI runs the same thing end to end in [`scripts/compose-smoke.sh`](scripts/compose-smoke.sh).

**Public demo on Render's free tier:** [`render.yaml`](render.yaml) describes
the API, dashboard and Redis; Postgres comes from Neon. Step-by-step:
[`DEPLOY.md`](DEPLOY.md).

**Hosting the dashboard and API separately?** The dashboard calls the API on
its own origin by default. To point it elsewhere, build it with
`VITE_API_URL=https://api.example.com` (the WebSocket URL is derived from it,
`wss://` over https) and set the backend's `CORS_ORIGINS` to the dashboard's
origin (comma-separated or a JSON list). Host ports are configurable with
`FRONTEND_PORT`, `API_PORT`, `POSTGRES_PORT` and `REDIS_PORT`.

**Behind another proxy (Render, Caddy, a load balancer)?** By default the
bundled nginx treats itself as the edge: the client IP is the TCP peer, and any
`X-Forwarded-For` a client sends is discarded. Behind another proxy that would
give every user the proxy's IP, and one shared login rate-limit bucket. Set
`TRUSTED_PROXIES` to that proxy's IPs/CIDRs (comma-separated) and nginx takes
the client IP from the header it sends:

| Variable | Default | Meaning |
|---|---|---|
| `TRUSTED_PROXIES` | *(off)* | Proxies allowed to report the client IP |
| `REAL_IP_HEADER` | `X-Forwarded-For` | Header carrying it (e.g. `X-Real-IP`) |
| `REAL_IP_RECURSIVE` | `off` | `off` uses the last address in the header (the one the trusted proxy appended), so a client can't forge it. Turn `on` only if every hop is listed in `TRUSTED_PROXIES`. |

Render appends to `X-Forwarded-For` rather than replacing it, so keep
`REAL_IP_RECURSIVE=off`; Caddy replaces it by default. Invalid values stop the
container at boot. After deploying, check the API log shows real client IPs.

The API applies **the same three settings itself**
([`app/core/client_ip.py`](backend/app/core/client_ip.py)), for hosts where
nothing but the platform's proxy sits in front of it, as on Render (see
[`DEPLOY.md`](DEPLOY.md)). In the compose stack the API trusts only the Docker
network, i.e. the nginx container (`API_TRUSTED_PROXIES`). Uvicorn's own
`--proxy-headers` is off, because with every address trusted it would take
the leftmost, client-controlled entry.

Local backend dev (without Docker):

```bash
cd backend
python -m venv .venv && .venv\Scripts\activate   # Windows
pip install -e ".[dev,ml]"                            # ml = scikit-learn for anomaly detection

alembic upgrade head                                  # Postgres schema (or: python -m app.cli init-db for SQLite)
python -m app.cli sync-rules                           # load the 4 rules + 2 anomaly detectors
python -m app.cli create-admin \                      # seed the first admin
    --username admin --email admin@argus.local --password 'change-me-123'

uvicorn app.main:app --reload
python -m app.cli simulate                             # (optional) replay a full attack playbook
pytest -q
```

> Zero-setup local dev defaults to a bundled **SQLite** database — set
> `DATABASE_URL=sqlite:///./argus.db` in `backend/.env`. Production uses PostgreSQL.

Frontend dashboard (in a second terminal):

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 — sign in with the admin you created
```

## API

Interactive docs live at `/docs`. Authentication is OAuth2 password flow →
JWT bearer token; access is gated by the role hierarchy **viewer < analyst < admin**.

| Method | Path | Role | Purpose |
|---|---|---|---|
| `POST` | `/api/auth/register` | public | Self-register (always created as `viewer`) |
| `POST` | `/api/auth/login` | public | Exchange credentials for a JWT (rate limited) |
| `POST` | `/api/auth/demo` | public | Passwordless read-only `viewer` token (`DEMO_MODE` only) |
| `GET`  | `/api/auth/me` | any | Current user profile |
| `GET`/`POST` | `/api/users` | admin | List / create users with an explicit role |
| `PATCH` | `/api/users/{id}/role` | admin | Change another user's role |
| `POST` | `/api/ingest` | analyst | Ingest a JSON batch of raw log lines |
| `POST` | `/api/ingest/file` | analyst | Ingest an uploaded log file |
| `POST` | `/api/ingest/agent` | ingest key | Batch from the [ingest agent](agent/) (`Bearer argus_…` key, per-key rate limit) |
| `GET`/`POST` | `/api/sources` | admin | Log sources; create one with its agent key (shown once) |
| `POST`/`DELETE` | `/api/sources/{id}/keys[/{key_id}]` | admin | Issue another key / revoke one |
| `GET`  | `/api/alerts` | any | List alerts (filter by status/severity/source IP) |
| `GET`  | `/api/alerts/{id}` | any | Inspect a single alert |
| `PATCH`| `/api/alerts/{id}/status` | analyst | Triage: acknowledge / resolve / false-positive |
| `WS`   | `/api/ws/alerts?token=…` | any | Live alert stream (WebSocket) |
| `POST` | `/api/ingest/analyze` | analyst (or the demo account, rate-limited) | Analyze pasted logs (auto-detect format) → threats found |
| `POST` | `/api/detection/anomaly-scan` | analyst | Run statistical + ML anomaly detectors over the recent window |
| `GET`  | `/api/detection/mitre-coverage` | any | ATT&CK techniques the rules cover, with alert counts |
| `GET`  | `/api/detection/tuning` | any | Per-rule false-positive rate + suppressed IPs |
| `POST` | `/api/maintenance/clear` | admin | Wipe events / alerts / enrichment (disabled in `DEMO_MODE`) |

Ingestion parses real log formats — Linux `auth.log`, nginx/Apache combined
access logs, and Suricata EVE JSON — into normalized, indexed events.
Passwords are Argon2id-hashed and every query is parameterized: the SQL
injection and fake auth of the [original project](docs/legacy/) are gone.
Login is rate limited in Redis — 20 attempts a minute per client IP, and 5
failed attempts per username per 15 minutes, after which even the right
password gets `429` + `Retry-After` until the window clears (tunable via
`AUTH_RATE_LIMIT_PER_IP` / `LOGIN_RATE_LIMIT_PER_USER`). If Redis is down the
limiter fails open and logs, rather than locking everyone out.

## Detection (M2)

Detection is **data, not code**: rules live as Sigma-style YAML files in
[`backend/app/detection/rules/`](backend/app/detection/rules/), not as
hard-coded `if` statements. Each rule maps to a [MITRE ATT&CK](https://attack.mitre.org/)
technique and a severity. Two rule shapes cover the original project's three
attack types plus brute force:

| Rule | Type | MITRE | Fires when |
|---|---|---|---|
| SSH brute force | threshold | T1110 | ≥5 failed SSH auths from one IP in 60s |
| HTTP flood / DoS | threshold | T1498 | ≥100 HTTP requests from one IP in 10s |
| Port scan | threshold (distinct) | T1046 | one IP hits ≥10 distinct ports in 60s |
| SQL injection probe | match | T1190 | a request path matches SQLi signatures |

On ingest, the engine evaluates every enabled rule over the new events and
persists scored alerts (deduplicated so detections don't storm the queue).
Threshold windows are **bounded by the last alert**: each alert records the
log time its window closed, and the next window for that rule and source IP
starts after it — whether the alert is open, resolved or a false positive —
so events already accounted for can't combine with one new line to re-fire
it. Activity that continues while an alert is open extends that alert.
Analysts then move each alert through its lifecycle — *open → acknowledged →
resolved / false-positive* — via the triage endpoint.

## Real-time & enrichment (M4)

- **Live alerts** — new alerts are pushed to the dashboard over a WebSocket
  (`/api/ws/alerts`) the instant detection fires, via a thread-safe in-process
  broadcaster. The dashboard falls back to polling if the socket drops.
- **IP enrichment** — source IPs are geolocated and reputation-scored, cached
  in the `ip_enrichment` table. Every provider is **optional and graceful**:
  set `GEOIP_USE_IPAPI=true` (free, key-less) or point `GEOIP_DB_PATH` at a
  MaxMind GeoLite2 file for geo, `ABUSEIPDB_API_KEY` for reputation, and
  `TOR_EXIT_LIST=true` to flag Tor exit nodes from the Tor Project's bulk
  exit list (fetched once a day and kept in memory) — fields simply stay null
  when unconfigured. Cached rows are looked up again after
  `ENRICHMENT_TTL_DAYS` (default 7); a failed refresh keeps the old values.
- **Attack map (removed)** — a D3 world map of alert origins shipped in M4 and
  was removed in M6 in favor of the MITRE-coverage and tuning panels. Geo
  fields are still stored on each enrichment record.

## Intelligence — anomaly detection & MITRE (M5)

Signatures only catch attacks you've written a rule for. Argus adds two
unsupervised detectors that flag IPs whose behavior deviates from the population:

- **Statistical** — a leave-one-out z-score on each IP's event volume (the
  baseline excludes the IP itself, so a lone outlier can't hide in its own average).
- **Machine learning** — an Isolation Forest over a per-IP feature vector
  (event count, distinct ports/paths/user-agents, error and failure rates, …);
  scikit-learn is imported lazily so the system still runs without the ML extra.

Run them on demand over the recent window via `POST /api/detection/anomaly-scan`.
Every alert — signature or anomaly — is mapped through a **MITRE ATT&CK catalog**
(`T1110` → "Brute Force / Credential Access") and risk-scored 0–100, blending
rule severity, detector confidence, and IP reputation.

Not sure of your log format? The **Analyze Logs** page takes a paste of *any*
log and a format-agnostic parser extracts the fields detection needs — so an
unknown firewall or app log still gets scanned.

## Simulate & tune (M6)

- **Attack simulator** — `python -m app.cli simulate` generates brute-force,
  SQL-injection, port-scan, HTTP-flood, and benign-baseline traffic and replays
  it through the real ingest pipeline, printing a per-scenario detection report.
  It doubles as an end-to-end check: every attack must fire, benign must stay silent.
- **False-positive tuning loop** — mark an alert **false positive** and the
  engine suppresses future alerts for that `(rule, source IP)` pair;
  `GET /api/detection/tuning` reports each rule's alert volume, false-positive
  rate, and suppressed-IP count so noisy rules are easy to spot and retune.

### Public demo mode

Set `DEMO_MODE=true` to host Argus as a public showcase:

- The login page gains **Explore the live demo**: a passwordless sign-in to a
  read-only `viewer` account (`POST /api/auth/demo`). It sees every alert,
  chart and report but can't ingest, triage or administer anything. The
  endpoint refuses to issue tokens if the demo username belongs to an analyst
  or admin.
- The demo account can also use **Analyze Logs** to load a freshly generated
  attack sample and scan it, so visitors see their own alert land on the
  dashboard. It can't paste its own logs in the UI, and the server caps it at
  `DEMO_ANALYZE_RATE_LIMIT_PER_IP` (default `10/10 minutes`),
  `DEMO_ANALYZE_RATE_LIMIT_GLOBAL` (default `300/hour`) and
  `DEMO_ANALYZE_MAX_LINES` (default 200) lines per scan.
- The attack simulator runs inside the API on boot and every
  `DEMO_SIMULATE_INTERVAL_MINUTES` (default 15), so alerts keep streaming into
  open dashboards over the WebSocket.
- At `DEMO_RESET_HOUR_UTC` (default 3) all events, alerts and enrichment are
  wiped and the simulator immediately re-seeds. Users and rules are kept.
- `POST /api/maintenance/clear` is disabled, even for admins.

Each scheduled run claims its time slot in Redis first, so a second replica
(e.g. during a rolling deploy) doesn't double up.

```bash
DEMO_MODE=true docker compose up --build
```



## Repository layout

```
argus-ids/
├── backend/            FastAPI app, detection engine, models, tests
│   ├── app/
│   │   ├── api/        routes (auth, users, ingest, agent, sources, alerts, detection,
│   │   │               maintenance, health, ws) + deps (auth/RBAC)
│   │   ├── core/       config, security (JWT/Argon2), rate limits, client IP, log redaction
│   │   ├── crud/       data-access layer (parameterized queries)
│   │   ├── db/         SQLAlchemy engine, session, portable types
│   │   ├── models/     database models
│   │   ├── schemas/    Pydantic request/response models
│   │   ├── detection/  rule engine (rules/*.yml), anomaly detection (z-score + Isolation
│   │   │               Forest), MITRE catalog, risk scoring, tuning
│   │   ├── ingest/     parsers (auth.log, nginx/Apache, Suricata, generic) + per-line
│   │   │               format detection + service
│   │   ├── enrich/     GeoIP, AbuseIPDB reputation, Tor exit list (cached, TTL)
│   │   ├── realtime/   WebSocket alert broadcaster
│   │   ├── simulator/  attack-replay scenarios + runner
│   │   ├── demo.py     DEMO_MODE scheduler (simulate + anomaly scan, nightly reset)
│   │   └── cli.py      ensure-admin, sync-rules, simulate, create-ingest-key, …
│   ├── alembic/        database migrations
│   └── tests/          pytest suite (SQLite-backed)
├── agent/              stdlib-only ingest agent (tails files / stdin → /api/ingest/agent)
├── frontend/           React + TS dashboard (Vite build, served by nginx in Docker)
├── simulator/          simulator docs (code lives in backend/app/simulator/)
├── scripts/            compose-smoke.sh: end-to-end Docker smoke test (run in CI)
├── render.yaml         Render Blueprint (free-tier demo; see DEPLOY.md)
├── data/samples/       sample logs (auth / nginx / suricata)
├── docs/               demo walkthrough; legacy/ keeps the original college project
└── .github/workflows/  CI (lint, type-check, migrate + drift check, test, agent, Docker smoke)
```

## Roadmap

- [x] **M0 — Scaffold:** repo, Docker, CI, data model, runnable API
- [x] **M1 — Secure core:** ingest API + parsers, Argon2 auth + RBAC, parameterized everything, migration
- [x] **M2 — Rule engine:** Sigma-style YAML rules (DoS / brute-force / port-scan / SQLi), MITRE mapping, persisted alerts + triage
- [x] **M3 — Dashboard:** React + TS UI — login, stat cards, severity/timeline charts, filterable alert table, inline triage
- [x] **M4 — Real-time + enrichment:** WebSocket live feed, GeoIP / AbuseIPDB enrichment (D3 attack map later removed in M6)
- [x] **M5 — Intelligence:** statistical + ML anomaly detection, MITRE ATT&CK catalog + coverage, risk scoring, any-format log analysis
- [x] **M6 — Demo & tuning:** attack-replay simulator, false-positive tuning loop, demo guide

**All six milestones complete** — the [commit history](https://github.com/Muskan-2504/Argus-IDS/commits/main) tells the build story, milestone by milestone.

## Screenshots

See **[`docs/DEMO.md`](docs/DEMO.md)** for a guided walkthrough (run steps, the
`simulate` command, paste-able test logs, and the tuning loop).

<!-- Drop PNGs into docs/screenshots/ and embed them here, e.g.:
![Dashboard](docs/screenshots/dashboard.png)
![Analyze Logs](docs/screenshots/analyze.png) -->

## License

MIT © 2026 Muskan Gupta — see [LICENSE](LICENSE).
