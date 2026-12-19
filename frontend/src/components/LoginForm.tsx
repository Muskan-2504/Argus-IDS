import { useState } from 'react'
import type { FormEvent } from 'react'

import { ApiError } from '../api/client'
import { useAuth } from '../auth/useAuth'

export function LoginForm() {
  const { login, loginDemo, demoMode } = useAuth()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)

  async function handleDemo() {
    setSubmitting(true)
    setError(null)
    try {
      await loginDemo()
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Demo sign-in failed. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault()
    setSubmitting(true)
    setError(null)
    try {
      await login(username, password)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Login failed. Please try again.')
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <form
        onSubmit={handleSubmit}
        className="w-full max-w-sm space-y-5 rounded-2xl border border-line bg-white p-8 shadow-xl"
      >
        <div className="flex flex-col items-center gap-2 text-center">
          <h1 className="text-xl font-semibold tracking-tight">Argus</h1>
          <p className="text-sm text-muted">Intrusion Detection System</p>
        </div>

        <label className="block text-sm">
          <span className="mb-1 block text-ink">Username</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            required
            className="w-full rounded-lg border border-ink bg-white px-3 py-2 outline-none focus:border-signal"
          />
        </label>

        <label className="block text-sm">
          <span className="mb-1 block text-ink">Password</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            required
            className="w-full rounded-lg border border-ink bg-white px-3 py-2 outline-none focus:border-signal"
          />
        </label>

        {error && (
          <p className="rounded-lg bg-signal/10 px-3 py-2 text-sm text-signal">{error}</p>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="w-full rounded-lg bg-signal px-3 py-2 font-medium text-white transition hover:bg-ink disabled:opacity-50"
        >
          {submitting ? 'Signing in…' : 'Sign in'}
        </button>

        {demoMode && (
          <div className="space-y-2 border-t border-line pt-5 text-center">
            <button
              type="button"
              onClick={handleDemo}
              disabled={submitting}
              className="w-full rounded-lg border border-signal px-3 py-2 font-medium text-signal transition hover:bg-signal/10 disabled:opacity-50"
            >
              Explore the live demo
            </button>
            <p className="text-xs text-muted">
              Simulated attacks run every few minutes, and you can scan your own samples. Data
              resets nightly.
            </p>
          </div>
        )}
      </form>
    </div>
  )
}
