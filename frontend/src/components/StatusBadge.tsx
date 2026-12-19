import type { AlertStatus } from '../api/types'
import { STATUS_LABELS } from '../lib/labels'

const STYLES: Record<AlertStatus, string> = {
  open: 'bg-signal/10 text-signal',
  acknowledged: 'bg-ink/10 text-ink',
  resolved: 'bg-line/60 text-muted',
  false_positive: 'bg-line/60 text-muted',
}

export function StatusBadge({ status }: { status: AlertStatus }) {
  return (
    <span className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium ${STYLES[status]}`}>
      {STATUS_LABELS[status]}
    </span>
  )
}
