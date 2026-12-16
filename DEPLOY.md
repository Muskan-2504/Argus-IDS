# Deploying the public demo on Render (free tier)

This puts Argus online as a read-only public demo, with no paid plans:

| Piece | Where | Plan |
|---|---|---|
| API (`argus-api`) | Render web service, built from `backend/Dockerfile` | Free |
| Dashboard (`argus-dashboard`) | Render static site, built from `frontend/` | Free |
| Redis (`argus-kv`) | Render Key Value, for login rate limits | Free |
| PostgreSQL | [Neon](https://neon.tech), via `DATABASE_URL` | Free |

Everything is described in [`render.yaml`](render.yaml), a Render Blueprint, so
you only fill in a few values once. Neon stands in for Render's own free
Postgres, which is deleted after 30 days.

## What "free" means here

- **The API sleeps after 15 minutes without traffic.** The next visitor waits
  about a minute while it wakes. Open WebSocket connections keep it awake while
  someone is watching the dashboard.
- **The demo keeps itself fresh anyway.** On every wake the API runs the attack
  simulator. If the nightly 03:00 UTC reset was missed while it slept (the
  last reset is 24 hours old or more), the reset runs first. Simulations then
  repeat every 15 minutes while it's awake.
- **Free Key Value doesn't keep data across restarts.** That only resets the
  login rate-limit counters; everything that matters lives in Postgres.
- **Neon suspends an idle database** after a few minutes. The first query
  after that takes a moment longer.
- Render gives 750 free instance hours a month per workspace. A sleeping
  service uses none; the static site doesn't count.

## 1. Create the database (Neon)

1. Create a Neon project. Pick the region **AWS US West 2 (Oregon)**, next to
   the Render services in `render.yaml`.
2. On the project dashboard, open **Connect** and copy the connection string
   with **connection pooling turned off**: the host must *not* contain
   `-pooler`. Migrations run at boot, and the API's driver uses prepared
   statements, which a transaction-mode pooler breaks.

   It looks like
   `postgresql://neondb_owner:…@ep-something-123456.us-west-2.aws.neon.tech/neondb?sslmode=require`.
   Use it as-is: the API switches `postgresql://` to its psycopg 3 driver, and
   special characters in the password are fine.

## 2. Create the services (Render Blueprint)

1. Push this repository to GitHub, if it isn't there already.
2. In Render: **New → Blueprint**, connect the repository, and pick the `main`
   branch. Render finds `render.yaml` and lists the three services.
3. Fill in the values it asks for:

   | Service | Variable | Value |
   |---|---|---|
   | argus-api | `DATABASE_URL` | the Neon connection string from step 1 |
   | argus-api | `CORS_ORIGINS` | `https://argus-dashboard.onrender.com` |
   | argus-api | `CREATE_ADMIN_USERNAME` | your admin username |
   | argus-api | `CREATE_ADMIN_EMAIL` | your email |
   | argus-api | `CREATE_ADMIN_PASSWORD` | a strong password (at least 8 characters) |
   | argus-dashboard | `VITE_API_URL` | `https://argus-api.onrender.com` |

   The two URLs assume Render gives the services their own names as
   subdomains. If a name is taken, Render adds a suffix
   (e.g. `argus-api-x1y2.onrender.com`); step 3 covers fixing that.
   Don't add a trailing slash to either URL.

4. Click **Apply**. Render creates Key Value, builds the API image (a few
   minutes the first time), and builds the dashboard.

`SECRET_KEY` is generated for you. Don't share it: anyone who has it can sign
tokens. Changing it later signs everyone out.

## 3. Check the URLs match

Open each service in the Render dashboard and compare its URL with what you
entered:

- If the **API** URL differs: set the dashboard's `VITE_API_URL` to the real
  one, then **Manual Deploy → Deploy latest commit** on `argus-dashboard`.
  The URL is baked in at build time, so it needs a rebuild.
- If the **dashboard** URL differs: set the API's `CORS_ORIGINS` to the real
  one and save. Render restarts the API.

## 4. Verify

1. `https://<api>/api/health` returns `"status":"ok"` and `"demo_mode":true`.
2. In the API's **Logs**, the first boot shows, in order:
   `Running upgrade … -> 0004`, `Admin '…' created`,
   `demo: reset cleared …` and `demo: simulated 149 events, 7 alerts`.
3. Open the dashboard and click **Explore the live demo**. You should see the
   read-only banner, alerts, the MITRE and tuning panels, and a green **Live**
   badge (the WebSocket is connected).
4. Sign out and sign in with your `CREATE_ADMIN_*` account. Admins can triage
   and analyze logs; clearing data stays disabled in demo mode.
5. **Check the client IP.** Look up your public IP (for example on
   <https://ifconfig.me>), reload the dashboard, and find your request in the
   API logs. The line must start with *your* IP, not a `10.x` or other
   internal address. If it shows an internal address, see the next section
   before relying on login rate limits.

### Why `TRUSTED_PROXIES=0.0.0.0/0,::/0` is safe on Render

The API can only be reached through Render's proxy, so every TCP peer is that
proxy. Render *appends* the client's address to `X-Forwarded-For` rather than
replacing the header. With `REAL_IP_RECURSIVE=false` the API takes the
**rightmost** entry, the one Render added, so a visitor who sends their own
`X-Forwarded-For` can't choose their IP. (The rules are in
[`backend/app/core/client_ip.py`](backend/app/core/client_ip.py).)

Render doesn't document this behaviour officially. Step 4.5 is how you confirm
it. If the logs show an internal address, Render added more than one hop:
list Render's internal range in `TRUSTED_PROXIES` instead (e.g. `10.0.0.0/8`)
and set `REAL_IP_RECURSIVE=true`, then check again.

## Day to day

- **Deploys:** push to `main`. `autoDeployTrigger: checksPass` makes Render wait
  until CI (lint, types, tests, schema drift check, Docker smoke test) is green.
- **Migrations** run automatically on every boot; they are idempotent.
- **Reset the demo now:** demo mode disables the clear endpoint, so restart
  the API after deleting the reset marker in Neon's SQL editor:
  `DELETE FROM system_state WHERE key = 'demo.last_reset';` The next boot
  sees no recorded reset and wipes and re-seeds the data.
- **Turn the demo off:** set `DEMO_MODE=false` on the API. The demo login
  disappears, the clear endpoint works again for admins, and the scheduler
  stops.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| API deploy fails at `alembic upgrade` | `DATABASE_URL` is wrong, or it's the pooled (`-pooler`) Neon URL |
| Dashboard says it can't reach the API, console shows CORS errors | `CORS_ORIGINS` doesn't exactly match the dashboard URL (scheme, no trailing slash) |
| No **Live** badge | `VITE_API_URL` isn't the API's `https://` URL, or the dashboard wasn't rebuilt after changing it |
| Dashboard routes like `/dashboard` 404 on refresh | the static site's rewrite rule (`/*` to `/index.html`) isn't active: check **Redirects/Rewrites** on `argus-dashboard` |
| Every visitor shares one rate-limit bucket | the client IP isn't resolved: see *Verify* step 5 |
| First request after a while takes ~1 minute | the free instance was asleep; expected |

## Things to confirm on first deploy

These details come from Render's docs but couldn't be tested without a Render
account. Each is quick to check, and the fix is to edit the setting in the
Render dashboard:

- The Key Value `connectionString` property fills `REDIS_URL` with a
  `redis://…` URL (API **Environment** tab).
- The `/*` to `/index.html` rewrite and the security headers appear on the
  static site.
- `NODE_VERSION=20` is picked up by the static-site build (the build log
  prints the Node version).
