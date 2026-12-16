/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** API origin for split hosting; empty = same origin (proxied /api). */
  readonly VITE_API_URL?: string
}

interface ImportMeta {
  readonly env: ImportMetaEnv
}
