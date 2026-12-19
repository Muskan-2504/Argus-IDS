import { Link } from 'react-router-dom'

import { canAnalyze as canAnalyzeLogs } from '../auth/access'
import { useAuth } from '../auth/useAuth'

const PANEL = 'rounded-xl border border-line bg-white p-5'

export function Home() {
  const auth = useAuth()
  const { user } = auth
  const canAnalyze = canAnalyzeLogs(auth)

  return (
    <main className="mx-auto max-w-7xl space-y-12 px-4 py-10">
      {/* Hero */}
      <section className="flex flex-col items-center gap-5 py-10 text-center">
        <p className="text-sm uppercase tracking-widest text-signal">Intrusion Detection System</p>
        <h1 className="max-w-3xl text-4xl font-bold tracking-tight text-ink sm:text-5xl">
          See every intrusion hiding in your logs
        </h1>
        <p className="max-w-2xl text-lg text-muted">
          Argus reads your server logs, finds attacks — brute force, SQL injection, port scans,
          behavioral anomalies — and lays them out on a live, MITRE-mapped dashboard. Paste a log
          and find out in seconds.
        </p>
        <div className="mt-2 flex flex-wrap items-center justify-center gap-3">
          {canAnalyze && (
            <Link
              to="/analyze"
              className="rounded-lg bg-signal px-6 py-3 text-base font-semibold text-white shadow-lg shadow-signal/20 transition hover:bg-ink"
            >
              Analyze your logs →
            </Link>
          )}
          <Link
            to="/dashboard"
            className="rounded-lg border border-ink px-6 py-3 text-base font-medium text-ink transition hover:bg-white"
          >
            View the dashboard
          </Link>
        </div>
        <p className="text-xs text-muted">
          Signed in as <span className="text-ink">{user?.username}</span> · self-hosted &amp;
          private — your logs never leave this machine
        </p>
      </section>

      {/* What you can do */}
      <section className="space-y-4">
        <h2 className="text-center text-sm font-semibold uppercase tracking-widest text-muted">
          What you can do
        </h2>
        <div className="grid gap-5 md:grid-cols-3">
          {/* Primary / highlighted feature */}
          <Link
            to={canAnalyze ? '/analyze' : '/dashboard'}
            className="group rounded-xl border border-signal bg-signal/5 p-5 ring-1 ring-signal/10 transition hover:border-signal hover:bg-signal/10 md:row-span-1"
          >
            <div className="mb-2 flex items-center gap-2">
              <span className="rounded-md bg-signal/10 px-2 py-0.5 text-xs font-semibold text-signal">
                Start here
              </span>
            </div>
            <h3 className="text-lg font-semibold text-ink">Analyze Logs</h3>
            <p className="mt-1 text-sm text-muted">
              Paste any log — SSH, web access, firewall, JSON, or something custom. Argus
              auto-detects the format, extracts the key fields (IPs, ports, paths, outcomes), and
              scans for threats instantly. No setup, no format wrangling.
            </p>
            <span className="mt-3 inline-block text-sm font-medium text-signal group-hover:text-ink">
              {canAnalyze ? 'Analyze logs →' : 'View results →'}
            </span>
          </Link>

          <div className={PANEL}>
            <h3 className="text-lg font-semibold text-ink">Live Dashboard</h3>
            <p className="mt-1 text-sm text-muted">
              Your triage center: severity breakdown, an attack-origin world map, an alert timeline,
              a live feed, and one-click status updates for every threat.
            </p>
            <Link
              to="/dashboard"
              className="mt-3 inline-block text-sm font-medium text-signal hover:text-ink"
            >
              Open dashboard →
            </Link>
          </div>

          <div className={PANEL}>
            <h3 className="text-lg font-semibold text-ink">Detection Engine</h3>
            <p className="mt-1 text-sm text-muted">
              Sigma-style signature rules plus statistical and machine-learning anomaly detection —
              each finding mapped to MITRE ATT&amp;CK and risk-scored 0–100.
            </p>
            <span className="mt-3 inline-block text-xs text-muted">
              Brute force · DoS · port scan · SQLi · anomalies
            </span>
          </div>
        </div>
      </section>
    </main>
  )
}
