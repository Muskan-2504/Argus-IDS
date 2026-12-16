import { createContext } from 'react'

import type { User } from '../api/types'

export interface AuthState {
  user: User | null
  loading: boolean
  /** True when the API runs in DEMO_MODE (read-only demo login available). */
  demoMode: boolean
  login: (username: string, password: string) => Promise<void>
  loginDemo: () => Promise<void>
  logout: () => void
}

export const AuthContext = createContext<AuthState | undefined>(undefined)
