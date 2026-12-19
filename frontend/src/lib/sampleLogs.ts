// Log samples for the Analyze page so anyone can see Argus work without
// pasting real data. Every click builds a fresh sample: a new attacker IP,
// timestamps from the last few minutes, and a random mix of usernames,
// payloads and ports. Each one still trips a real detection rule, and a new
// source IP means a new alert on the dashboard instead of a deduplicated
// repeat. All attacker IPs come from the RFC 5737 documentation ranges.

export interface LogSample {
  id: string
  label: string
  blurb: string
  generate: () => string
}

const pick = <T,>(items: readonly T[]): T => items[Math.floor(Math.random() * items.length)]
const between = (min: number, max: number): number =>
  min + Math.floor(Math.random() * (max - min + 1))
const shuffle = <T,>(items: readonly T[]): T[] => {
  const out = [...items]
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1))
    ;[out[i], out[j]] = [out[j], out[i]]
  }
  return out
}

// Each attack type draws from its own documentation range, so two different
// samples never share an attacker (a shared IP would extend the open alert
// instead of raising a new one).
const attackerIp = (net: string): string => `${net}.${between(2, 254)}`
const HOSTS = ['web-01', 'web-02', 'api-01', 'db-01', 'bastion', 'mail-01'] as const

// Start a sample a few minutes in the past so no line lands in the future;
// the backend reads zone-less timestamps as UTC.
const startTime = (): Date => new Date(Date.now() - between(2, 8) * 60_000)
const pad = (n: number): string => String(n).padStart(2, '0')
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const clock = (d: Date): string =>
  `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`
const syslogTime = (d: Date): string =>
  `${MONTHS[d.getUTCMonth()]} ${String(d.getUTCDate()).padStart(2, ' ')} ${clock(d)}`
const accessTime = (d: Date): string =>
  `${pad(d.getUTCDate())}/${MONTHS[d.getUTCMonth()]}/${d.getUTCFullYear()}:${clock(d)} +0000`
const eveTime = (d: Date): string => d.toISOString().replace('Z', '000+0000')
const later = (d: Date, seconds: number): Date => new Date(d.getTime() + seconds * 1000)

// auth.log: 5–9 failed SSH logins from one IP within a minute trips
// brute_force_ssh (>=5 / 60s). A legitimate login from inside is mixed in.
const USERS = ['root', 'admin', 'ubuntu', 'oracle', 'postgres', 'test', 'git', 'deploy', 'pi', 'ftp']
const INSIDERS = ['alice', 'bob', 'carol', 'dave'] as const

function sshBruteForce(): string {
  const ip = attackerIp('198.51.100')
  const host = pick(HOSTS)
  let t = startTime()
  let pid = between(10000, 30000)
  const port = between(40000, 60000)
  const lines: string[] = []
  const attempts = between(5, 9)
  const goodAt = between(0, attempts)
  for (let i = 0; i < attempts; i++) {
    if (i === goodAt) {
      lines.push(
        `${syslogTime(t)} ${host} sshd[${pid++}]: Accepted password for ${pick(INSIDERS)} from 10.0.0.${between(2, 60)} port ${between(40000, 60000)} ssh2`,
      )
    }
    const user = pick(USERS)
    const who = user === 'root' ? 'root' : `invalid user ${user}`
    lines.push(
      `${syslogTime(t)} ${host} sshd[${pid++}]: Failed password for ${who} from ${ip} port ${port + i} ssh2`,
    )
    t = later(t, between(1, 4))
  }
  return lines.join('\n')
}

// Access log: 1–3 SQL-injection probes among ordinary requests. Payloads are
// URL-encoded so spaces survive the request line.
const SQLI = [
  '/products?id=1%20UNION%20SELECT%20username,password%20FROM%20users',
  "/login.php?user=admin%27%20OR%20%271%27=%271",
  '/item?id=5%20OR%201=1',
  '/search?q=x%27;%20DROP%20TABLE%20orders;--',
  '/news?id=2%20UNION%20SELECT%20table_name%20FROM%20information_schema.tables',
  '/api/user?id=7%20UNION%20SELECT%20null,version()',
] as const
const CLEAN = ['/', '/index.html', '/about', '/products', '/contact', '/static/app.css', '/favicon.ico']
const TOOLS = ['sqlmap/1.7.2#stable (https://sqlmap.org)', 'sqlmap/1.5.2#stable', 'Havij', 'python-requests/2.31.0']
const BROWSERS = [
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4)',
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X)',
]

function webSqli(): string {
  const ip = attackerIp('203.0.113')
  const tool = pick(TOOLS)
  let t = startTime()
  const line = (src: string, path: string, status: number, agent: string): string =>
    `${src} - - [${accessTime(t)}] "GET ${path} HTTP/1.1" ${status} ${between(200, 9000)} "-" "${agent}"`
  const probes = shuffle(SQLI).slice(0, between(1, 3))
  const lines: string[] = []
  for (let i = 0; i < between(1, 2); i++) {
    lines.push(line(`10.0.0.${between(2, 60)}`, pick(CLEAN), 200, pick(BROWSERS)))
    t = later(t, between(1, 6))
  }
  for (const probe of probes) {
    lines.push(line(ip, probe, pick([200, 403, 500]), tool))
    t = later(t, between(1, 5))
  }
  lines.push(line(`10.0.0.${between(2, 60)}`, pick(CLEAN), 200, pick(BROWSERS)))
  return lines.join('\n')
}

// Suricata EVE JSON: one source probing 10–16 distinct ports within a minute
// trips port_scan (>=10 distinct ports / 60s).
const PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200]

function portScan(): string {
  const ip = attackerIp('192.0.2')
  const target = `10.0.0.${between(2, 60)}`
  let t = startTime()
  const srcPort = between(40000, 60000)
  return shuffle(PORTS)
    .slice(0, between(10, 16))
    .map((port, i) => {
      const line = JSON.stringify({
        timestamp: eveTime(t),
        event_type: 'alert',
        src_ip: ip,
        src_port: srcPort + i,
        dest_ip: target,
        dest_port: port,
        proto: 'TCP',
        alert: { signature: 'ET SCAN Potential Port Scan', severity: 2 },
      })
      t = later(t, between(1, 3))
      return line
    })
    .join('\n')
}

export const SAMPLE_LOGS: LogSample[] = [
  {
    id: 'ssh-brute-force',
    label: 'SSH brute-force',
    blurb: 'Linux /var/log/auth.log — repeated failed logins from one attacker',
    generate: sshBruteForce,
  },
  {
    id: 'web-sqli',
    label: 'SQL injection',
    blurb: 'nginx/apache access log — injection probes against a web app',
    generate: webSqli,
  },
  {
    id: 'port-scan',
    label: 'Port scan',
    blurb: 'Suricata EVE JSON — one host sweeping many ports',
    generate: portScan,
  },
]
