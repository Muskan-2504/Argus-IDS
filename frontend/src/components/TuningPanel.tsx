import type { RuleTuning } from '../api/types'

// Colour the false-positive rate: green when clean, amber/red as it climbs.
function rateClass(rate: number): string {
  if (rate >= 0.5) return 'text-red-400'
  if (rate > 0) return 'text-amber-400'
  return 'text-slate-400'
}

export function TuningPanel({ rules }: { rules: RuleTuning[] }) {
  if (rules.length === 0) {
    return <p className="text-sm text-slate-500">No rules to tune yet.</p>
  }

  return (
    <div className="overflow-x-auto">
      <table className="min-w-full text-sm">
        <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
          <tr>
            <th className="py-2 pr-4">Rule</th>
            <th className="py-2 pr-4">Alerts</th>
            <th className="py-2 pr-4">False positives</th>
            <th className="py-2 pr-4">FP rate</th>
            <th className="py-2 pr-4">Suppressed IPs</th>
            <th className="py-2">Suggestion</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/70">
          {rules.map((r) => (
            <tr key={r.rule_key}>
              <td className="py-2 pr-4 font-medium text-slate-200">{r.name}</td>
              <td className="py-2 pr-4 text-slate-300">{r.alerts}</td>
              <td className="py-2 pr-4 text-slate-300">{r.false_positives}</td>
              <td className={`py-2 pr-4 font-medium ${rateClass(r.false_positive_rate)}`}>
                {Math.round(r.false_positive_rate * 100)}%
              </td>
              <td className="py-2 pr-4 text-slate-300">{r.suppressed_ips}</td>
              <td className="py-2 text-xs text-slate-400">{r.suggestion}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
