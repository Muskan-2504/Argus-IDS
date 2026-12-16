// Where the API lives. Empty (the default) means "same origin": the Vite dev
// server and the production nginx image both proxy /api to the backend. Set
// VITE_API_URL at build time only when the API is on a different origin, e.g.
// VITE_API_URL=https://api.example.com (that origin must be in CORS_ORIGINS).

export const API_BASE = (import.meta.env.VITE_API_URL ?? '').trim().replace(/\/+$/, '')

/** Absolute or same-origin URL for an API path such as `/api/alerts`. */
export function apiUrl(path: string): string {
  return `${API_BASE}${path}`
}

/** WebSocket URL for an API path: wss:// when the API is served over https. */
export function wsUrl(path: string): string {
  const url = new URL(`${API_BASE || window.location.origin}${path}`)
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:'
  return url.toString()
}
