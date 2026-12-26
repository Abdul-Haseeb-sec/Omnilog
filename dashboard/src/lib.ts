export type Severity = 'critical' | 'high' | 'medium' | 'low'
export type Verdict = 'TRUE POSITIVE' | 'FALSE POSITIVE' | 'UNKNOWN'

export interface Alert {
  source_ip: string
  tag_ip?: string | null
  incident?: number
  dest_ip?: string
  classification: Verdict
  classification_source?: string
  detection_type?: string
  detection_label?: string
  detection_confidence?: string
  severity?: Severity
  mitre?: string
  meaning?: string
  action?: string
  time_known?: boolean
  window_start: string
  window_end: string
  event_count: number
  raw_logs?: Record<string, unknown>[]
  intel_details?: Record<string, unknown>
  dynamic_context?: Record<string, unknown>
  victim?: { ip?: string; mac?: string; host?: string; user?: string; name?: string }
  attacker?: { ip?: string }
}

/** Alerts that belong to one story, grouped by the server */
export interface Incident {
  id: number
  severity: Severity
  title: string
  address: string
  steps: string[]
  alert_count: number
  start: string | null
  end: string | null
}

export interface Check {
  id?: string
  name: string
  severity: Severity
  mitre: string
  meaning: string
}

export interface Coverage {
  file: string
  format: string
  read: number | null
  used: number | null
  truncated?: boolean
  untimed?: number
}

export interface Report {
  timestamp: string
  alerts: Alert[]
  incidents?: Incident[]
  checks?: Check[]
  request_id?: string
  coverage?: Coverage
  pcap_stats?: Record<string, unknown>
}

export interface Run {
  id: string
  timestamp: string
  alert_count: number
  file?: string
  mode?: string
  rule_name?: string
}

export interface AlertFilter {
  query: string
  level: Severity | 'all'
}
export const NO_FILTER: AlertFilter = { query: '', level: 'all' }

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low']
export const SEV_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
}
export const VERDICT_LABEL: Record<Verdict, string> = {
  'TRUE POSITIVE': 'Malicious',
  'FALSE POSITIVE': 'Safe',
  UNKNOWN: 'Needs review',
}

/** Used until the server says what its own limit is */
export const DEFAULT_UPLOAD_MB = 500
export const MISSING = 'Not found in this file'

export const sev = (a: Alert): Severity => a.severity ?? 'low'
export const title = (a: Alert) => a.detection_label || a.detection_type || 'Alert'
export const isIp = (s: string) =>
  /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || (s.includes(':') && /^[0-9a-f:.]+$/i.test(s))

export const when = (iso: string, known = true) =>
  known && iso ? iso.replace('T', ' ').slice(0, 19) : 'No timestamp'

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
}

const API = import.meta.env.VITE_API_URL || (import.meta.env.DEV ? 'http://localhost:5000' : '')
export const KEY = 'OMNILOG_API_KEY'
export const readKey = () => {
  try {
    return localStorage.getItem(KEY) || ''
  } catch {
    return ''
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const key = readKey() || import.meta.env.VITE_API_KEY
  let res: Response
  try {
    res = await fetch(API + path, {
      ...init,
      headers: { ...init.headers, ...(key ? { 'X-API-Key': key } : {}) },
    })
  } catch {
    throw new Error('Cannot reach the analysis server. Start it with: python api_server.py')
  }
  const body = await res.json().catch(() => ({}))
  if (res.status === 401) throw new Error('The server needs an API key. Add it in Settings.')
  if (!res.ok) throw new Error((body as { error?: string }).error || `Request failed (${res.status})`)
  return body as T
}

export interface UploadProgress {
  phase: 'uploading' | 'analysing'
  loaded: number
  total: number
}

export function uploadReport(
  file: File,
  onProgress: (state: UploadProgress) => void,
  signal?: AbortSignal,
): Promise<Report> {
  const key = readKey() || import.meta.env.VITE_API_KEY
  const form = new FormData()
  form.append('file', file)

  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open('POST', API + '/upload')
    if (key) xhr.setRequestHeader('X-API-Key', key)

    xhr.upload.onprogress = e => {
      if (e.lengthComputable) {
        onProgress({ phase: 'uploading', loaded: e.loaded, total: e.total })
      }
    }
    xhr.upload.onload = () => {
      onProgress({ phase: 'analysing', loaded: file.size, total: file.size })
    }
    xhr.onload = () => {
      let body: Record<string, unknown> = {}
      try {
        body = JSON.parse(xhr.responseText || '{}')
      } catch {
        body = {}
      }
      if (xhr.status === 401) {
        reject(new Error('The server needs an API key. Add it in Settings.'))
        return
      }
      if (xhr.status === 413) {
        reject(new Error("This file is over the server's upload limit."))
        return
      }
      if (xhr.status === 429) {
        reject(new Error('Too many uploads in a minute. Wait a moment and try again.'))
        return
      }
      if (xhr.status === 504) {
        reject(new Error('Analysis took too long and timed out on the server.'))
        return
      }
      if (xhr.status < 200 || xhr.status >= 300) {
        const msg = typeof body.error === 'string' && body.error.trim()
          ? body.error
          : `The server returned an error (${xhr.status}).`
        reject(new Error(msg))
        return
      }
      resolve(body as unknown as Report)
    }
    xhr.onerror = () => {
      reject(new Error('Cannot reach the analysis server. Start it with: python api_server.py'))
    }
    xhr.onabort = () => {
      reject(new DOMException('Cancelled', 'AbortError'))
    }
    signal?.addEventListener('abort', () => xhr.abort())

    onProgress({ phase: 'uploading', loaded: 0, total: file.size || 1 })
    xhr.send(form)
  })
}

export function ctxValue(a: Alert | undefined, ...keys: string[]): string | null {
  if (!a) return null
  for (const k of keys) {
    const v = a.dynamic_context?.[k] ?? a.intel_details?.[k]
    if (v != null && String(v).trim() !== '') return String(v).trim()
  }
  return null
}

export function isIncomplete(report: Report | null, failed = false): boolean {
  if (failed || !report?.coverage) return failed
  const { format, read, used } = report.coverage
  if (format === 'Plain text') return true
  if (used != null && read != null && used < read) return true
  if (report.coverage.truncated) return true
  if (report.coverage.untimed) return true
  return false
}

/** "3 packets were" / "1 line was", matching what the file is made of. */
export const skippedText = (n: number, format?: string) => {
  const unit = format === 'Packet capture' ? 'packet' : 'line'
  return `${n.toLocaleString()} ${unit}${n === 1 ? ' was' : 's were'}`
}

export interface IncidentSummary {
  /** Sources besides the one shown that triggered the same detection */
  otherAttackers: number
  primary: Alert | null
  highestSeverity: Severity | null
  counts: Record<Severity, number>
  incomplete: boolean
  skipped: number
  plainText: boolean
  victim: {
    ip: string | null
    mac: string | null
    hostName: string | null
    userAccount: string | null
    fullName: string | null
  }
  attacker: {
    ip: string | null
    malware: string | null
    c2Ip: string | null
    c2Port: string | null
  }
}

export function extractIncident(report: Report, failed = false): IncidentSummary {
  const alerts = report.alerts
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const a of alerts) counts[sev(a)]++

  const highestSeverity = SEVERITIES.find(s => counts[s] > 0) ?? null

  // Prefer the highest-severity alert that carries host or malware/C2 context
  const score = (a: Alert) => {
    const sevRank = (4 - SEVERITIES.indexOf(sev(a))) * 100
    const ctxBoost =
      (ctxValue(a, 'Malware') ? 30 : 0) +
      (ctxValue(a, 'C2 IP') ? 15 : 0) +
      (ctxValue(a, 'Host Name') ? 10 : 0) +
      (ctxValue(a, 'MAC Address') ? 5 : 0) +
      (ctxValue(a, 'Full Name', 'Windows User Account') ? 5 : 0)
    return sevRank + ctxBoost
  }

  const primary = alerts.length
    ? [...alerts].sort((a, b) => score(b) - score(a) || b.event_count - a.event_count)[0]
    : null

  const findAcross = (pred: (a: Alert) => string | null): string | null => {
    if (primary) {
      const p = pred(primary)
      if (p) return p
    }
    for (const a of alerts) {
      const v = pred(a)
      if (v) return v
    }
    return null
  }

  const cov = report.coverage
  const skipped = cov?.used != null && cov.read != null && cov.read > cov.used ? cov.read - cov.used : 0
  const plainText = cov?.format === 'Plain text'

  return {
    primary,
    highestSeverity,
    counts,
    incomplete: isIncomplete(report, failed),
    skipped,
    plainText,
    // Older saved reports have no victim/attacker, only the alert's own context
    victim: primary?.victim ? {
      ip: primary.victim.ip ?? null,
      mac: primary.victim.mac ?? null,
      hostName: primary.victim.host ?? null,
      userAccount: primary.victim.user ?? null,
      fullName: primary.victim.name ?? null,
    } : {
      ip: primary?.source_ip ?? null,
      mac: primary ? ctxValue(primary, 'MAC Address') : null,
      hostName: primary ? ctxValue(primary, 'Host Name') : null,
      userAccount: primary ? ctxValue(primary, 'Windows User Account', 'Machine Account') : null,
      fullName: primary ? ctxValue(primary, 'Full Name') : null,
    },
    otherAttackers: primary?.attacker?.ip
      ? new Set(alerts.filter(a => title(a) === title(primary)).map(a => a.source_ip)).size - 1
      : 0,
    attacker: {
      ip: primary?.attacker?.ip ?? null,
      malware: findAcross(a => ctxValue(a, 'Malware')),
      c2Ip: findAcross(a => ctxValue(a, 'C2 IP')),
      c2Port: findAcross(a => ctxValue(a, 'C2 Port')),
    },
  }
}

export function buildIncidentSummary(report: Report): string {
  const s = extractIncident(report)
  const lines: string[] = ['OmniLog incident summary']
  if (report.coverage?.file) lines.push(`File: ${report.coverage.file} (${report.coverage.format})`)
  if (report.coverage?.read != null) {
    const covLine = report.coverage.used != null
      ? `Coverage: ${report.coverage.used.toLocaleString()} of ${report.coverage.read.toLocaleString()} ${report.coverage.format === 'Packet capture' ? 'packets' : 'records'} understood`
      : `Coverage: ${report.coverage.read.toLocaleString()} packets read`
    lines.push(covLine)
  }
  if (s.incomplete) lines.push('Status: Incomplete check')
  else if (s.highestSeverity) {
    lines.push(`Status: ${SEV_LABEL[s.highestSeverity]} (${report.alerts.length} ${report.alerts.length === 1 ? 'alert' : 'alerts'})`)
  } else {
    lines.push('Status: No threats found by these checks')
  }

  lines.push('')
  lines.push('Victim')
  lines.push(`  IP: ${s.victim.ip ?? MISSING}`)
  lines.push(`  MAC: ${s.victim.mac ?? MISSING}`)
  lines.push(`  Host name: ${s.victim.hostName ?? MISSING}`)
  lines.push(`  User account: ${s.victim.userAccount ?? MISSING}`)
  lines.push(`  Full name: ${s.victim.fullName ?? MISSING}`)

  lines.push('')
  lines.push('Attacker / C2')
  lines.push(`  IP: ${s.attacker.ip ?? MISSING}${s.otherAttackers ? ` (and ${s.otherAttackers} other sources)` : ''}`)
  lines.push(`  Malware: ${s.attacker.malware ?? MISSING}`)
  lines.push(`  C2 IP: ${s.attacker.c2Ip ?? MISSING}`)
  lines.push(`  C2 port: ${s.attacker.c2Port ?? MISSING}`)

  if (report.alerts.length > 0) {
    lines.push('')
    lines.push('Top alerts')
    for (const a of report.alerts.slice(0, 10)) {
      lines.push(`  - [${SEV_LABEL[sev(a)]}] ${title(a)} | ${a.source_ip} | ${a.event_count} events | ${when(a.window_start, a.time_known)}`)
    }
    if (report.alerts.length > 10) {
      lines.push(`  ...and ${report.alerts.length - 10} more in the full report`)
    }
  }
  return lines.join('\n')
}

export function download(name: string, type: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export function toCsv(alerts: Alert[]) {
  const cell = (v: unknown) => {
    let s = String(v ?? '')
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s
    return `"${s.replace(/"/g, '""')}"`
  }
  const head = [
    'Severity', 'Detection', 'MITRE', 'Source', 'Target', 'Verdict', 'Events', 'First seen', 'Last seen',
    'Malware', 'Host name', 'MAC address', 'User account', 'Full name', 'C2 IP', 'C2 port',
  ]
  const rows = alerts.map(a => {
    const ctx = a.dynamic_context
    return [
      SEV_LABEL[sev(a)],
      title(a),
      a.mitre,
      a.source_ip,
      a.dest_ip,
      VERDICT_LABEL[a.classification],
      a.event_count,
      when(a.window_start, a.time_known),
      when(a.window_end, a.time_known),
      ctx?.['Malware'],
      ctx?.['Host Name'],
      ctx?.['MAC Address'],
      ctx?.['Windows User Account'],
      ctx?.['Full Name'],
      ctx?.['C2 IP'],
      ctx?.['C2 Port'],
    ]
  })
  return '\uFEFF' + [head, ...rows].map(r => r.map(cell).join(',')).join('\r\n')
}

export function sampleFile() {
  const pad = (n: number) => String(n).padStart(2, '0')
  const ssh = (s: number, ip: string, verb = 'Failed') =>
    `Dec 23 10:${pad(Math.floor(s / 60))}:${pad(s % 60)} web01 sshd[9]: ${verb} password for root from ${ip} port ${40000 + s} ssh2`
  const lines = [
    ...Array.from({ length: 12 }, (_, i) => ssh(i * 3, '203.0.113.5')),
    ssh(50, '203.0.113.5', 'Accepted'),
    ...Array.from({ length: 24 }, (_, i) => ssh(200 + i * 20, `198.51.100.${i + 1}`)),
    ssh(900, '10.0.0.12', 'Accepted'),
  ]
  return new File([lines.join('\n') + '\n'], 'sample-auth.log')
}
