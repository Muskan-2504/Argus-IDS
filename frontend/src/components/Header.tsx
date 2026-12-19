import { NavLink } from 'react-router-dom'

import { canAnalyze } from '../auth/access'
import { useAuth } from '../auth/useAuth'

type NavItem = {
  to: string
  label: string
  end?: boolean
  analystOnly?: boolean
}

const NAV: NavItem[] = [
  { to: '/', label: 'Home', end: true },
  { to: '/analyze', label: 'Analyze Logs', analystOnly: true },
  { to: '/dashboard', label: 'Dashboard' },
]

const linkClass = (isActive: boolean): string =>
  isActive
    ? 'rounded-md bg-line px-3 py-1 font-bold text-ink'
    : 'rounded-md px-3 py-1 font-semibold text-muted transition hover:bg-white hover:text-ink'

export function Header() {
  const auth = useAuth()
  const { user, logout, demoMode } = auth
  const items = NAV.filter((item) => !item.analystOnly || canAnalyze(auth))

  return (
    <header className="border-b border-line bg-white">
      {demoMode && (
        <div className="bg-signal px-4 py-1.5 text-center text-xs text-white">
          Public demo · simulated attacks arrive every few minutes · scan a sample on Analyze Logs ·
          data resets nightly
        </div>
      )}
      <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
        <div className="flex items-center gap-6">
          <NavLink to="/" className="flex items-center gap-2">
            <span className="font-semibold tracking-tight">Argus</span>
            <span className="hidden text-xs text-muted sm:inline">Intrusion Detection</span>
          </NavLink>
          <nav className="flex items-center gap-1 text-sm">
            {items.map((item) => (
              <NavLink key={item.to} to={item.to} end={item.end}>
                {({ isActive }) => <span className={linkClass(isActive)}>{item.label}</span>}
              </NavLink>
            ))}
          </nav>
        </div>
        <div className="flex items-center gap-3 text-sm">
          <span className="text-muted">
            {user?.username} · <span className="text-muted">{user?.role}</span>
          </span>
          <button
            onClick={logout}
            className="rounded-md border border-ink px-3 py-1 transition hover:bg-white"
          >
            Sign out
          </button>
        </div>
      </div>
    </header>
  )
}
