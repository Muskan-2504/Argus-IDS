import type { AuthState } from './context'

/** Analysts and admins can scan any logs; in demo mode the read-only demo
 *  visitor can scan the generated samples too (the server rate-limits it). */
export function canAnalyze({ user, demoMode }: Pick<AuthState, 'user' | 'demoMode'>): boolean {
  return user?.role === 'admin' || user?.role === 'analyst' || (demoMode && user?.role === 'viewer')
}

/** The demo visitor: may scan samples but not paste their own logs. */
export function isDemoVisitor({ user, demoMode }: Pick<AuthState, 'user' | 'demoMode'>): boolean {
  return demoMode && user?.role === 'viewer'
}
