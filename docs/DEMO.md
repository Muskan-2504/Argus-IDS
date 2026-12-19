# Argus — Demo Guide

A five-minute tour of the running system: how to launch it, what to click, and
logs you can paste to see detections fire.

## 1. Run it (two terminals)

**Backend** (FastAPI on `:8000`):
```bash
cd backend
python -m venv .venv && . .venv/Scripts/activate   # first time only
pip install -e ".[dev,ml]"                          # first time only
uvicorn app.main:app --reload
```

**Frontend** (Vite on `:5173`):
```bash
cd frontend
npm install        # first time only
npm run dev
```

Open **http://localhost:5173** and sign in with the admin you bootstrap:
```bash
cd backend
python -m app.cli init-db          # SQLite dev DB (or: alembic upgrade head for Postgres)
python -m app.cli sync-rules       # load the 4 rules + 2 anomaly detectors
python -m app.cli create-admin --username admin --email admin@argus.local --password 'change-me-123'
```

> Local dev defaults to a bundled SQLite database (`backend/.env` →
> `DATABASE_URL=sqlite:///...`). Production uses PostgreSQL.

## 2. One-command demo (attack simulator)

Replay a full attack playbook — brute force, SQL injection, port scan, HTTP
flood, plus benign baseline traffic — straight through the detection pipeline:

```bash
cd backend
python -m app.cli simulate            # ingest all scenarios at once
python -m app.cli simulate --replay --speed 1   # pace them for a live dashboard
```
```
scenario        events  alerts   status
brute_force          8       1   ok
sqli                 4       4   ok
port_scan           12       1   ok
http_dos           120       1   ok
benign               5       0   ok      <- no false alarms
```
Refresh the dashboard and the alerts, charts, and live feed fill in.

## 3. Analyze your own logs

Go to **Analyze Logs**, leave the format on **Auto-detect**, paste, and hit
**Scan for threats**. Each block below uses a fresh IP so it fires cleanly
(click **Clear all** on the dashboard first for a blank slate).

**SSH brute-force → `T1110` (high):**
```
Jul 02 09:15:01 web-01 sshd[41001]: Failed password for invalid user admin from 203.0.113.101 port 51001 ssh2
Jul 02 09:15:04 web-01 sshd[41002]: Failed password for invalid user admin from 203.0.113.101 port 51002 ssh2
Jul 02 09:15:07 web-01 sshd[41003]: Failed password for root from 203.0.113.101 port 51003 ssh2
Jul 02 09:15:10 web-01 sshd[41004]: Failed password for root from 203.0.113.101 port 51004 ssh2
Jul 02 09:15:13 web-01 sshd[41005]: Failed password for invalid user oracle from 203.0.113.101 port 51005 ssh2
Jul 02 09:15:16 web-01 sshd[41006]: Failed password for invalid user postgres from 203.0.113.101 port 51006 ssh2
```

**Web SQL injection → `T1190` (high):**
```
203.0.113.102 - - [02/Jul/2026:09:16:20 +0000] "GET /products?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 200 5123 "-" "sqlmap/1.7"
203.0.113.102 - - [02/Jul/2026:09:16:22 +0000] "GET /login?user=admin%27%20OR%20%271%27=%271 HTTP/1.1" 403 210 "-" "sqlmap/1.7"
```

**Any unknown format → still detected** (a made-up firewall log; the generic
extractor pulls the IP + "failure" out anyway — Results shows *Generic
(auto-extracted)*):
```
2026-07-02 09:18:01 fw01 ssh login failure for root from 203.0.113.104 (attempt 1)
2026-07-02 09:18:03 fw01 ssh login failure for root from 203.0.113.104 (attempt 2)
2026-07-02 09:18:05 fw01 ssh login failure for admin from 203.0.113.104 (attempt 3)
2026-07-02 09:18:07 fw01 ssh login failure for admin from 203.0.113.104 (attempt 4)
2026-07-02 09:18:09 fw01 ssh login failure for oracle from 203.0.113.104 (attempt 5)
2026-07-02 09:18:11 fw01 ssh login failure for postgres from 203.0.113.104 (attempt 6)
```

## 4. What to look at on the Dashboard

- **Stat cards / severity doughnut / timeline** — the shape of what's been found.
- **Live feed** — new alerts stream in over the WebSocket as you analyze.
- **MITRE ATT&CK coverage** — techniques grouped by tactic, with alert counts.
- **Detection tuning** — per-rule false-positive rate and suppressed-IP count.
- **Alerts table** — change an alert's status; MITRE column shows the technique name.

## 5. Close the loop (false-positive tuning)

1. In the Alerts table, set a noisy alert's status to **False positive**.
2. The **Detection tuning** panel updates that rule's FP rate and suppressed-IP count.
3. Re-analyze the same attacker — Argus now **suppresses** it (no repeat alert)
   until you reopen the loop.

## 6. Other things to try

- **Anomaly detection:** `POST /api/detection/anomaly-scan` (in `/docs`) flags
  IPs whose behaviour is a statistical/ML outlier over the recent window.
- **RBAC:** register a viewer account — no Analyze tab, no triage, 403 on admin actions.
- **Public demo mode:** `DEMO_MODE=true docker compose up --build`, then open
  http://localhost:8080 and click **Explore the live demo**. You're signed in
  as a viewer that can also scan samples on **Analyze Logs** (rate-limited);
  simulated attacks land every 15 minutes and the data resets nightly. See the README's *Public demo mode* section for the settings.
- **API docs:** interactive Swagger UI at **http://localhost:8000/docs**.
