import { useAnalyze } from '../analyze/useAnalyze'
import { ApiError, api } from '../api/client'
import type { AnalyzeResult, SourceType } from '../api/types'
import { SeverityBadge } from '../components/SeverityBadge'
import { ANALYZABLE_FORMATS, SOURCE_TYPE_LABELS } from '../lib/labels'
import { SAMPLE_LOGS } from '../lib/sampleLogs'
import { isDemoVisitor } from '../auth/access'
import { useAuth } from '../auth/useAuth'

const PANEL = 'rounded-xl border border-line bg-white p-4'

export function AnalyzePage() {
  // State lives in the AnalyzeProvider so it survives navigating to the
  // dashboard and back; it only resets on a full page refresh.
  const {
    text,
    setText,
    format,
    setFormat,
    result,
    setResult,
    error,
    setError,
    loading,
    setLoading,
    clear,
  } = useAnalyze()
  // Demo visitors scan generated samples only; they can't paste their own logs.
  const demo = isDemoVisitor(useAuth())

  const scan = async () => {
    setLoading(true)
    setError(null)
    try {
      setResult(
        await api.analyzeLogs({
          text,
          source_type: format === 'auto' ? null : format,
        }),
      )
    } catch (err) {
      setResult(null)
      setError(err instanceof ApiError ? err.message : 'Could not analyze the logs.')
    } finally {
      setLoading(false)
    }
  }

  const loadSample = (sampleText: string) => {
    setText(sampleText)
    setFormat('auto')
    setResult(null)
    setError(null)
  }

  return (
    <main className="mx-auto max-w-7xl space-y-6 px-4 py-6">
      <div>
        <h1 className="text-lg font-semibold">Analyze Logs</h1>
        <p className="mt-1 max-w-3xl text-sm text-muted">
          Paste log lines from your server and Argus scans them for intrusion attempts — SSH
          brute-force, SQL injection, port scans, and more. Works with any format: leave it on
          auto-detect and Argus reads each line in its own format, so one paste can mix SSH, web and
          Suricata logs (blank lines between them are fine). It extracts the key fields (IPs, ports,
          paths, outcomes) even from logs it has never seen.
        </p>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <section className={`${PANEL} space-y-4`}>
          <div className="flex flex-wrap items-end gap-3">
            <label className="text-sm">
              <span className="mb-1 block text-muted">Log format</span>
              <select
                value={format}
                onChange={(e) => setFormat(e.target.value as typeof format)}
                className="rounded-md border border-ink bg-white px-3 py-1.5 text-sm"
              >
                <option value="auto">Auto-detect</option>
                {ANALYZABLE_FORMATS.map((f) => (
                  <option key={f.value} value={f.value}>
                    {f.label}
                  </option>
                ))}
              </select>
            </label>
            <div className="text-xs text-muted">
              <span className="mb-1 block text-muted">Load a sample</span>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_LOGS.map((s) => (
                  <button
                    key={s.id}
                    title={s.blurb}
                    onClick={() => loadSample(s.generate())}
                    className="rounded-md border border-ink px-2.5 py-1.5 text-ink transition hover:bg-white"
                  >
                    {s.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          <textarea
            value={text}
            onChange={(e) => setText(e.target.value)}
            readOnly={demo}
            spellCheck={false}
            rows={16}
            placeholder={
              demo
                ? 'Load a sample above, then scan it. Each one is a fresh attack.'
                : 'Paste raw log lines here, one per line — e.g.\n' +
                  'Jun 10 06:11:01 web-01 sshd[20144]: Failed password for root from 203.0.113.5 port 54001 ssh2'
            }
            className="w-full resize-y rounded-md border border-ink bg-white p-3 font-mono text-xs text-ink placeholder:text-muted focus:border-signal focus:outline-none"
          />

          <div className="flex items-center gap-3">
            <button
              onClick={scan}
              disabled={loading || text.trim() === ''}
              className="rounded-md bg-signal px-4 py-2 text-sm font-medium text-white transition hover:bg-ink disabled:cursor-not-allowed disabled:opacity-40"
            >
              {loading ? 'Scanning…' : 'Scan for threats'}
            </button>
            {text !== '' && (
              <button onClick={clear} className="text-sm text-muted transition hover:text-ink">
                Clear
              </button>
            )}
          </div>

          <p className="border-t border-line pt-3 text-xs text-muted">
            {demo
              ? 'Demo: load a sample and scan it. Results go to the shared demo dashboard, which resets nightly. Scans are rate-limited.'
              : '🔒 Runs locally. Logs you paste are analyzed on your own machine and stored in your own database — nothing is sent to a third party.'}
          </p>
        </section>

        <section className={PANEL}>
          <h2 className="mb-3 text-sm font-semibold text-ink">Results</h2>
          <Results loading={loading} error={error} result={result} />
        </section>
      </div>
    </main>
  )
}

function Results({
  loading,
  error,
  result,
}: {
  loading: boolean
  error: string | null
  result: AnalyzeResult | null
}) {
  if (loading) {
    return <p className="text-sm text-muted">Scanning your logs…</p>
  }
  if (error) {
    return <p className="rounded-lg bg-signal/10 px-3 py-2 text-sm text-signal">{error}</p>
  }
  if (!result) {
    return (
      <p className="text-sm text-muted">
        Paste logs (or load a sample) and hit <span className="text-ink">Scan for threats</span> to
        see what Argus finds.
      </p>
    )
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2 text-xs text-muted">
        {result.auto_detected && Object.keys(result.formats).length > 1 ? (
          // A mixed paste: one chip per format, with how many lines it parsed.
          <>
            <span>Detected:</span>
            {(Object.entries(result.formats) as [SourceType, number][]).map(([kind, n]) => (
              <span key={kind} className="rounded-full bg-line px-2 py-0.5 text-ink">
                {SOURCE_TYPE_LABELS[kind]} × {n}
              </span>
            ))}
          </>
        ) : (
          <span className="rounded-full bg-line px-2 py-0.5 text-ink">
            {result.auto_detected ? 'Detected: ' : ''}
            {SOURCE_TYPE_LABELS[result.detected_source_type]}
          </span>
        )}
        <span>
          {result.parsed} of {result.received} lines parsed
        </span>
        {result.skipped > 0 && <span className="text-ink">{result.skipped} skipped</span>}
      </div>

      {result.parsed === 0 ? (
        <p className="rounded-lg bg-white px-3 py-2 text-sm text-ink">
          Nothing parsed. These lines don&apos;t match the{' '}
          {SOURCE_TYPE_LABELS[result.detected_source_type]} format — try a different format above,
          or check that you pasted complete log lines.
        </p>
      ) : result.alerts.length === 0 ? (
        <p className="rounded-lg bg-white px-3 py-2 text-sm text-ink">
          ✓ No new threats detected in these logs. (An attacker already flagged on your dashboard
          won&apos;t be re-raised until you resolve it.)
        </p>
      ) : (
        <>
          <p className="text-sm text-ink">
            {result.alerts.length} threat{result.alerts.length > 1 ? 's' : ''} found — now on your
            dashboard.
          </p>
          <ul className="space-y-2">
            {result.alerts.map((a) => (
              <li key={a.id} className="rounded-lg border border-line bg-white p-3">
                <div className="flex items-start justify-between gap-2">
                  <span className="font-medium text-ink">{a.title}</span>
                  <SeverityBadge severity={a.severity} />
                </div>
                {a.description && <p className="mt-1 text-xs text-muted">{a.description}</p>}
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted">
                  {a.source_ip && (
                    <span>
                      Source <span className="text-ink">{a.source_ip}</span>
                    </span>
                  )}
                  {a.mitre_technique && (
                    <span>
                      MITRE <span className="text-ink">{a.mitre_technique}</span>
                      {a.technique_name && (
                        <span className="text-muted"> · {a.technique_name}</span>
                      )}
                    </span>
                  )}
                  <span>
                    Risk <span className="text-ink">{a.score}</span>
                  </span>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}
