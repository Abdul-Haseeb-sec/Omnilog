import { useMemo, useRef, useState } from 'react'
import { ArrowLeft, ArrowRight } from 'lucide-react'
import type { Alert, AlertFilter, Check, Verdict } from './lib'
import { MISSING, SEVERITIES, SEV_LABEL, VERDICT_LABEL, isIp, sev, title, when } from './lib'
import { CopyField } from './components/CopyValue'
import { EmptyState } from './components/EmptyState'
import { PageHead } from './components/PageHead'
import { StatusBadge } from './components/StatusBadge'

export { OverviewView as Overview } from './components/OverviewView'
export { StatusBadge as Sev } from './components/StatusBadge'

const isNarrow = () => window.matchMedia('(max-width: 900px)').matches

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

const PAGE = 100

/** The engine stores every login name under one key, whatever the system */
const contextLabel = (key: string) => {
  if (key === 'Windows User Account') return 'User account'
  const words = key.replace(/_/g, ' ')
  return words[0].toUpperCase() + words.slice(1)
}

export function Alerts({
  alerts,
  selected,
  select,
  tag,
  filter,
  setFilter,
}: {
  alerts: Alert[]
  selected: Alert | null
  select: (a: Alert | null) => void
  tag: (ip: string, v: Verdict) => void
  filter: AlertFilter
  setFilter: (f: AlertFilter) => void
}) {
  const { query, level } = filter
  const [limit, setLimit] = useState(PAGE)
  const list = useRef<HTMLUListElement>(null)
  const listScroll = useRef(0)
  const change = (next: Partial<AlertFilter>) => {
    setLimit(PAGE)
    select(null)
    setFilter({ ...filter, ...next })
  }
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

  const counts = useMemo(() => {
    const n: Record<string, number> = { all: alerts.length }
    for (const a of alerts) n[sev(a)] = (n[sev(a)] ?? 0) + 1
    return n
  }, [alerts])

  // Arrow keys move between alerts only while the list has focus, so they still scroll the page elsewhere
  const onListKey = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return
    const rows = [...(list.current?.querySelectorAll<HTMLButtonElement>('.alert-row') ?? [])]
    const next = rows[rows.indexOf(document.activeElement as HTMLButtonElement) + (e.key === 'ArrowDown' ? 1 : -1)]
    if (!next) return
    e.preventDefault()
    next.focus()
    if (!isNarrow()) next.click()
  }

  const pick = (a: Alert) => {
    listScroll.current = window.scrollY
    select(a)
    if (isNarrow()) requestAnimationFrame(() => window.scrollTo(0, 0))
  }
  const back = () => {
    select(null)
    requestAnimationFrame(() => window.scrollTo(0, listScroll.current))
  }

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
    <>
    <div className={selected ? 'hide-narrow' : undefined}>
      <PageHead title="Alerts" note="Most serious first. Select one to see its evidence." />
    </div>
    <div className={`split${selected ? ' has-selection' : ''}`}>
      <div className="list-panel">
        <div className="filters">
          <input
            className="input"
            type="search"
            placeholder="Search address, detection, technique"
            aria-label="Search alerts"
            value={query}
            onChange={e => change({ query: e.target.value })}
          />
          <div className="chips" role="group" aria-label="Filter by severity">
            {(['all', ...SEVERITIES] as const).map(s => (
              <button
                key={s}
                type="button"
                className="chip"
                aria-pressed={level === s}
                disabled={!counts[s]}
                onClick={() => change({ level: s })}
              >
                {s === 'all' ? 'All' : SEV_LABEL[s]} <span className="chip-count">{(counts[s] ?? 0).toLocaleString()}</span>
              </button>
            ))}
          </div>
        </div>
        {shown.length === 0 ? (
          <p className="t-13 muted list-note">
            No alerts match this filter.
          </p>
        ) : (
          <ul ref={list} className="alert-rows" onKeyDown={onListKey}>
            {shown.slice(0, limit).map((a, i) => (
              <li key={`${a.source_ip}-${a.window_start}-${i}`}>
                <button
                  type="button"
                  className="alert-row"
                  aria-current={a === current}
                  onClick={() => pick(a)}
                >
                  <span className="alert-row-top">
                    <StatusBadge level={sev(a)} />
                    <span className="t-13 muted">{VERDICT_LABEL[a.classification]}</span>
                  </span>
                  <span className="alert-row-title">{title(a)}</span>
                  <span className="alert-row-path mono">
                    <span>{a.source_ip}</span>
                    {a.dest_ip && (
                      <>
                        <ArrowRight size={12} aria-label="to" />
                        <span>{a.dest_ip}</span>
                      </>
                    )}
                    <span className="alert-row-count">{a.event_count.toLocaleString()}×</span>
                  </span>
                </button>
              </li>
            ))}
            {shown.length > limit && (
              <li className="show-more">
                <button type="button" className="btn" onClick={() => setLimit(limit + PAGE)}>
                  Show {Math.min(PAGE, shown.length - limit)} more of {(shown.length - limit).toLocaleString()}
                </button>
              </li>
            )}
          </ul>
        )}
      </div>

      {current ? (
        <article className="detail-panel">
          <button type="button" className="btn back-btn" onClick={back}>
            <ArrowLeft size={14} aria-hidden="true" />
            All alerts
          </button>
          <div className="detail-head">
            <div className="detail-tags">
              <StatusBadge level={sev(current)} />
              <span className="t-13 muted">{VERDICT_LABEL[current.classification]}</span>
            </div>
            <h2>{title(current)}</h2>
            {current.meaning && <p className="muted">{current.meaning}</p>}
          </div>
          {current.action && (
            <p className="next-step">
              <strong>Next step</strong>
              {current.action}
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
              <h3>Context</h3>
              <dl className="field-list">
                {contextEntries.map(([k, v]) => (
                  <CopyField
                    key={k}
                    label={contextLabel(k)}
                    value={String(v)}
                    mono={/ip|mac|port|hash/i.test(k)}
                  />
                ))}
              </dl>
            </div>
          )}
          {!!current.raw_logs?.length && (
            <div>
              <h3>
                Evidence
                {current.raw_logs.length < current.event_count && (
                  <span className="t-13 muted">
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
          {isIp(current.tag_ip ?? '') && (
            <div className="detail-actions">
              <button type="button" className="btn danger" onClick={() => tag(current.tag_ip!, 'TRUE POSITIVE')}>
                Mark {current.tag_ip} malicious
              </button>
              <button type="button" className="btn" onClick={() => tag(current.tag_ip!, 'FALSE POSITIVE')}>
                Mark {current.tag_ip} safe
              </button>
            </div>
          )}
        </article>
      ) : (
        <EmptyState title="Select an alert" description="Choose an alert from the list to review its context and evidence." />
      )}
    </div>
    </>
  )
}

export function Sources({ alerts, open }: { alerts: Alert[]; open: (a: Alert, query?: string) => void }) {
  const [limit, setLimit] = useState(PAGE)
  if (!alerts.length) {
    return (
      <EmptyState
        title="No source addresses"
        description="Source addresses appear here once an analysis raises at least one alert."
      />
    )
  }
  const groups = new Map<string, Alert[]>()
  for (const a of alerts) {
    const list = groups.get(a.source_ip)
    if (list) list.push(a)
    else groups.set(a.source_ip, [a])
  }
  return (
    <>
    <PageHead title="Sources" note="Who or what each alert came from." />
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
          {[...groups].slice(0, limit).map(([ip, list]) => (
            <tr key={ip}>
              <td data-label="Source">
                <button type="button" className="mono text-link" onClick={() => open(list[0], ip)}>
                  {ip}
                </button>
              </td>
              <td data-label="Highest severity"><StatusBadge level={sev(list[0])} /></td>
              <td data-label="Alerts" className="mono">{list.length}</td>
              <td data-label="Detections">{[...new Set(list.map(title))].join(', ')}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {groups.size > limit && (
        <div className="show-more">
          <button type="button" className="btn" onClick={() => setLimit(limit + PAGE)}>
            Show {Math.min(PAGE, groups.size - limit)} more of {(groups.size - limit).toLocaleString()}
          </button>
        </div>
      )}
    </div>
    </>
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
  const rows = checks
    .map(c => ({ ...c, raised: alerts.filter(a => (c.id ? a.detection_type === c.id : title(a) === c.name)).length }))
    .sort((a, b) => Number(b.raised > 0) - Number(a.raised > 0) || SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity))
  return (
    <>
    <PageHead title="Detections" note={`${rows.filter(c => c.raised).length} of ${rows.length} checks raised an alert on this file.`} />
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
          {rows.map(c => (
            <tr key={c.name}>
              <td data-label="Check" className="strong">{c.name}</td>
              <td data-label="Severity"><StatusBadge level={c.severity} /></td>
              <td data-label="MITRE" className="mono nowrap">{c.mitre || '—'}</td>
              <td data-label="What it looks for" className="muted">{c.meaning}</td>
              <td data-label="Result" className={c.raised ? 'raised' : 'muted'}>
                {c.raised ? `${c.raised.toLocaleString()} raised` : 'None'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
    </>
  )
}
