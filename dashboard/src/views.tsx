import { useEffect, useMemo, useState } from 'react'
import type { Alert, Check, Severity, Verdict } from './lib'
import { MISSING, SEVERITIES, SEV_LABEL, VERDICT_LABEL, isIp, sev, title, when } from './lib'
import { CopyField } from './components/CopyValue'
import { EmptyState } from './components/EmptyState'
import { StatusBadge } from './components/StatusBadge'

export { OverviewView as Overview } from './components/OverviewView'
export { StatusBadge as Sev } from './components/StatusBadge'

function evidenceLine(e: Record<string, unknown>) {
  if (e.raw_line) return String(e.raw_line)
  const t = Number(e.ts)
  const time = t > 1e8 && t < 4e9 ? new Date(t * 1000).toISOString().slice(11, 19) + '  ' : ''
  return (
    time +
    Object.entries(e)
      .filter(([k, v]) => v !== '' && v != null && !['ts', 'id.orig_h', 'pcap_event'].includes(k))
      .map(([k, v]) => `${k}=${v}`)
      .join('  ')
  )
}

export function Alerts({
  alerts,
  selected,
  select,
  tag,
  active,
}: {
  alerts: Alert[]
  selected: Alert | null
  select: (a: Alert) => void
  tag: (ip: string, v: Verdict) => void
  active: boolean
}) {
  const [query, setQuery] = useState('')
  const [level, setLevel] = useState<Severity | 'all'>('all')
  const shown = useMemo(
    () =>
      alerts.filter(
        a =>
          (level === 'all' || sev(a) === level) &&
          `${title(a)} ${a.source_ip} ${a.dest_ip ?? ''} ${a.mitre ?? ''}`.toLowerCase().includes(query.toLowerCase()),
      ),
    [alerts, level, query],
  )
  const current = selected && shown.includes(selected) ? selected : shown[0]

  useEffect(() => {
    if (!active) return
    const onKey = (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return
      e.preventDefault()
      const idx = current ? shown.indexOf(current) : -1
      const next = shown[idx + (e.key === 'ArrowDown' ? 1 : -1)]
      if (next) select(next)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [active, shown, current, select])

  if (!alerts.length) {
    return (
      <EmptyState
        title="No alerts raised"
        description="None of the checks that ran triggered an alert for this file. Check Detections to see what was inspected."
      />
    )
  }

  const contextEntries = Object.entries({ ...current?.dynamic_context, ...current?.intel_details }).filter(
    ([k, v]) => k !== 'Executive Summary' && v !== '' && v != null,
  )

  return (
    <div className="split">
      <div className="list-panel">
        <div className="filters">
          <input
            className="input"
            type="search"
            placeholder="Search address, detection, technique"
            aria-label="Search alerts"
            value={query}
            onChange={e => setQuery(e.target.value)}
          />
          <div className="chips" role="group" aria-label="Filter by severity">
            {(['all', ...SEVERITIES] as const).map(s => (
              <button key={s} type="button" className="chip" aria-pressed={level === s} onClick={() => setLevel(s)}>
                {s === 'all' ? 'All' : SEV_LABEL[s]}
              </button>
            ))}
          </div>
        </div>
        {shown.length === 0 ? (
          <p className="t-13 muted" style={{ padding: 16 }}>
            No alerts match this filter.
          </p>
        ) : (
          <ul className="alert-rows">
            {shown.map((a, i) => (
              <li key={`${a.source_ip}-${a.window_start}-${i}`}>
                <button
                  type="button"
                  className={`alert-row edge-${sev(a)}`}
                  aria-current={a === current}
                  onClick={() => select(a)}
                >
                  <span style={{ fontWeight: 500, fontSize: 15 }}>{title(a)}</span>
                  <span className="mono t-13 muted">{a.source_ip}</span>
                  <span style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                    <StatusBadge level={sev(a)} />
                    <span className="t-13 muted">{VERDICT_LABEL[a.classification]}</span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>

      {current ? (
        <article className="detail-panel">
          <div>
            <StatusBadge level={sev(current)} />
          </div>
          <h2 className="t-28" style={{ fontWeight: 600 }}>{title(current)}</h2>
          {current.meaning && <p className="t-15 muted" style={{ maxWidth: '70ch' }}>{current.meaning}</p>}
          {current.action && (
            <p className="t-15">
              <strong>Next step:</strong> {current.action}
            </p>
          )}
          <dl className="field-list">
            <CopyField label="Source" value={current.source_ip} mono />
            <CopyField label="Target" value={current.dest_ip ?? null} mono />
            <CopyField label="Events" value={String(current.event_count)} mono />
            <CopyField label="First seen (UTC)" value={current.time_known === false ? MISSING : when(current.window_start, true)} mono />
            <CopyField label="Last seen (UTC)" value={current.time_known === false ? MISSING : when(current.window_end, true)} mono />
            <CopyField label="MITRE ATT&CK" value={current.mitre ?? null} mono />
            <CopyField label="Basis" value={current.classification_source || current.detection_confidence || null} />
          </dl>
          {contextEntries.length > 0 && (
            <div>
              <h3 className="t-20" style={{ fontWeight: 600, marginBottom: 8 }}>Context</h3>
              <dl className="field-list">
                {contextEntries.map(([k, v]) => (
                  <CopyField
                    key={k}
                    label={k.replace(/_/g, ' ')}
                    value={String(v)}
                    mono={/ip|mac|port|hash/i.test(k)}
                  />
                ))}
              </dl>
            </div>
          )}
          {!!current.raw_logs?.length && (
            <div>
              <h3 className="t-20" style={{ fontWeight: 600, marginBottom: 8 }}>
                Evidence
                {current.raw_logs.length < current.event_count && (
                  <span className="t-13 muted" style={{ fontWeight: 400, marginLeft: 8 }}>
                    {current.raw_logs.length} of {current.event_count}
                  </span>
                )}
              </h3>
              <ol className="evidence-box mono">
                {current.raw_logs.map((e, i) => (
                  <li key={i}>{evidenceLine(e)}</li>
                ))}
              </ol>
            </div>
          )}
          {isIp(current.source_ip) && (
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, paddingTop: 8 }}>
              <button type="button" className="btn danger" onClick={() => tag(current.source_ip, 'TRUE POSITIVE')}>
                Mark address malicious
              </button>
              <button type="button" className="btn" onClick={() => tag(current.source_ip, 'FALSE POSITIVE')}>
                Mark address safe
              </button>
            </div>
          )}
        </article>
      ) : (
        <EmptyState title="Select an alert" description="Choose an alert from the list to review its context and evidence." />
      )}
    </div>
  )
}

export function Sources({ alerts, open }: { alerts: Alert[]; open: (a: Alert) => void }) {
  if (!alerts.length) {
    return (
      <EmptyState
        title="No source addresses"
        description="Source addresses appear here once an analysis raises at least one alert."
      />
    )
  }
  const groups = new Map<string, Alert[]>()
  alerts.forEach(a => groups.set(a.source_ip, [...(groups.get(a.source_ip) ?? []), a]))
  return (
    <div className="data-table-wrap">
      <table>
        <thead>
          <tr>
            <th>Source</th>
            <th>Highest severity</th>
            <th>Alerts</th>
            <th>Detections</th>
          </tr>
        </thead>
        <tbody>
          {[...groups].map(([ip, list]) => (
            <tr key={ip}>
              <td>
                <button type="button" className="mono" style={{ textDecoration: 'underline', textUnderlineOffset: 3 }} onClick={() => open(list[0])}>
                  {ip}
                </button>
              </td>
              <td><StatusBadge level={sev(list[0])} /></td>
              <td className="mono">{list.length}</td>
              <td>{[...new Set(list.map(title))].join(', ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function Detections({ checks, alerts }: { checks: Check[]; alerts: Alert[] }) {
  if (!checks.length) {
    return (
      <EmptyState
        title="No detection metadata"
        description="This report did not include a list of checks."
      />
    )
  }
  return (
    <div className="data-table-wrap">
      <table>
        <thead>
          <tr>
            <th>Check</th>
            <th>Severity</th>
            <th>MITRE</th>
            <th>What it looks for</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          {checks.map(c => {
            const n = alerts.filter(a => title(a) === c.name).length
            return (
              <tr key={c.name}>
                <td style={{ fontWeight: 500 }}>{c.name}</td>
                <td><StatusBadge level={c.severity} /></td>
                <td className="mono">{c.mitre}</td>
                <td className="muted">{c.meaning}</td>
                <td>{n ? `${n} raised` : 'None'}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}
