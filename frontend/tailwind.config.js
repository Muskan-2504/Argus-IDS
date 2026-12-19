/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        // Swiss signal palette: off-white paper, black ink, one electric blue.
        paper: '#f4f4f1',
        ink: '#0a0a0a',
        muted: '#6b6b66',
        line: '#d5d5cf',
        signal: '#2b2bff',
        severity: {
          info: '#38bdf8',
          low: '#22c55e',
          medium: '#eab308',
          high: '#f97316',
          critical: '#ef4444',
        },
      },
    },
  },
  plugins: [],
}
