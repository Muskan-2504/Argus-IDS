import type { Severity } from '../api/types'

// Static class strings (so Tailwind doesn't purge them).
const STYLES: Record<Severity, string> = {
  critical: 'bg-signal text-white ring-signal',
  high: 'bg-signal/10 text-signal ring-signal/40',
  medium: 'bg-white text-ink ring-ink/40',
  low: 'bg-white text-muted ring-line',
  info: 'bg-white text-muted ring-line',
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-block rounded-full px-2 py-0.5 text-xs font-medium uppercase ring-1 ring-inset ${STYLES[severity]}`}
    >
      {severity}
    </span>
  )
}
