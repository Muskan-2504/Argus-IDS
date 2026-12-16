# Argus Frontend

The analyst dashboard — **React 18 + TypeScript + Vite + Tailwind**, with
Chart.js for visualization.

## Features

- **Login** via the API's OAuth2 flow; JWT persisted in `localStorage`.
- **Threat overview** — stat cards (total / open / high+critical / source IPs).
- **Charts** — alert mix by severity (doughnut) and alert volume over time (bar).
- **Alert table** — severity & status badges, clickable MITRE technique links,
  filters (severity / status / source IP), and **inline triage** (acknowledge /
  resolve / false-positive) for analysts and admins.
- **Real-time** — a WebSocket stream pushes new alerts into a live feed and
  the table; a poll backstops a dropped socket.

## Develop

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173  (proxies /api to http://localhost:8000)
```

Run the backend (`uvicorn app.main:app --reload`) alongside it, then sign in
with the admin you created via `python -m app.cli create-admin`.

## Production

`docker compose up` (from the repo root) builds this into an nginx image that
serves the static bundle on port 8080 and reverse-proxies `/api`, including
the alert WebSocket, to the backend: the browser only ever talks to one
origin, so no CORS setup is needed.

To host the dashboard apart from the API, set `VITE_API_URL` at build time
(`docker build --build-arg VITE_API_URL=https://api.example.com .`). REST
calls go to that origin and the WebSocket to its `ws://`/`wss://` twin; add
the dashboard's origin to the backend's `CORS_ORIGINS`.

Behind another reverse proxy, set `TRUSTED_PROXIES` (see the root README) so
nginx takes the client IP from that proxy; the logic lives in
[`nginx/15-trusted-proxies.sh`](nginx/15-trusted-proxies.sh). URL handling lives in
[`src/api/config.ts`](src/api/config.ts).

## Scripts

| Command | What it does |
|---|---|
| `npm run dev` | Start the Vite dev server with API proxy |
| `npm run build` | Type-check (`tsc -b`) and produce a production build |
| `npm run lint` | ESLint (flat config) |
| `npm run typecheck` | Type-check without emitting |

## Structure

```
src/
├── api/         typed client, domain types, API/WebSocket URL config
├── auth/        AuthProvider, context, useAuth hook
├── components/  Header, LoginForm, AlertTable, AlertFilters, StatCards, charts, badges
├── lib/         formatting + label helpers
└── pages/       Dashboard
```
