import { ALERT_STATUSES, type Alert, type AlertStatus } from '../api/types'
import { formatTimestamp, mitreUrl } from '../lib/format'
import { STATUS_LABELS } from '../lib/labels'
import { SeverityBadge } from './SeverityBadge'
import { StatusBadge } from './StatusBadge'

interface Props {
  alerts: Alert[]
  canTriage: boolean
  onTriage: (id: number, status: AlertStatus) => void
}

export function AlertTable({ alerts, canTriage, onTriage }: Props) {
  if (alerts.length === 0) {
    return (
      <div className="rounded-xl border border-line bg-white p-10 text-center text-muted">
        No alerts match the current filters.
      </div>
    )
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-line">
      <table className="min-w-full divide-y divide-line text-sm">
        <thead className="bg-white text-left text-xs uppercase tracking-wide text-muted">
          <tr>
            <th className="px-4 py-3">Severity</th>
            <th className="px-4 py-3">Alert</th>
            <th className="px-4 py-3">Source IP</th>
            <th className="px-4 py-3">MITRE</th>
            <th className="px-4 py-3">Detected</th>
            <th className="px-4 py-3">Status</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {alerts.map((alert) => (
            <tr key={alert.id} className="hover:bg-white">
              <td className="px-4 py-3">
                <SeverityBadge severity={alert.severity} />
              </td>
              <td className="px-4 py-3">
                <div className="font-medium text-ink">{alert.title}</div>
                {alert.description && (
                  <div className="text-xs text-muted">{alert.description}</div>
                )}
              </td>
              <td className="px-4 py-3 font-mono text-ink">{alert.source_ip ?? '—'}</td>
              <td className="px-4 py-3">
                {alert.mitre_technique ? (
                  <div className="leading-tight">
                    <a
                      href={mitreUrl(alert.mitre_technique)}
                      target="_blank"
                      rel="noreferrer"
                      className="text-signal hover:underline"
                    >
                      {alert.mitre_technique}
                    </a>
                    {alert.technique_name && (
                      <div className="text-xs text-ink">{alert.technique_name}</div>
                    )}
                    {alert.tactic && <div className="text-[11px] text-muted">{alert.tactic}</div>}
                  </div>
                ) : (
                  '—'
                )}
              </td>
              <td className="whitespace-nowrap px-4 py-3 text-muted">
                {formatTimestamp(alert.created_at)}
              </td>
              <td className="px-4 py-3">
                {canTriage ? (
                  <select
                    value={alert.status}
                    onChange={(e) => onTriage(alert.id, e.target.value as AlertStatus)}
                    className="rounded-md border border-ink bg-white px-2 py-1 text-xs outline-none focus:border-signal"
                  >
                    {ALERT_STATUSES.map((status) => (
                      <option key={status} value={status}>
                        {STATUS_LABELS[status]}
                      </option>
                    ))}
                  </select>
                ) : (
                  <StatusBadge status={alert.status} />
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
