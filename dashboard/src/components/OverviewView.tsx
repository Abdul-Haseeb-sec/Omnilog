import { useMemo } from 'react'
import type { Alert, Report } from '../lib'
import {
  SEVERITIES,
  SEV_LABEL,
  buildIncidentSummary,
  extractIncident,
  sev,
  skippedText,
  title,
  when,
} from '../lib'
import { CopyButton, CopyField } from './CopyValue'
import { CleanBadge, IncompleteBadge, StatusBadge } from './StatusBadge'

interface Group {
  name: string
  alerts: Alert[]
  start: number
  end: number
  events: number
}

/** One row per detection, so forty guessers read as one line instead of forty. */
function groupAlerts(alerts: Alert[]): Group[] {
  const groups = new Map<string, Group>()
  for (const a of alerts) {
    const start = Date.parse(a.window_start)
    if (a.time_known === false || !Number.isFinite(start)) continue
    const end = Math.max(Date.parse(a.window_end) || start, start)
    const g = groups.get(title(a))
    if (g) {
      g.alerts.push(a)
      g.start = Math.min(g.start, start)
      g.end = Math.max(g.end, end)
      g.events += a.event_count
    } else {
      groups.set(title(a), { name: title(a), alerts: [a], start, end, events: a.event_count })
    }
  }
  return [...groups.values()]
}

/** When the recorded events happened, thinned to what a lane can show. */
function eventMarks(g: Group): number[] {
  const step = Math.max(1, (g.end - g.start) / 150)
  const seen = new Map<number, number>([[0, g.start]])
  for (const a of g.alerts) {
    for (const e of a.raw_logs ?? []) {
      const n = Number(e.ts)
      const ms = Number.isFinite(n) ? n * 1000 : Date.parse(String(e.ts))
      if (ms >= g.start && ms <= g.end) seen.set(Math.round((ms - g.start) / step), ms)
    }
  }
  return [...new Set([...seen.values(), g.end])]
}

function AlertTimeline({ alerts, open }: { alerts: Alert[]; open: (a: Alert, query?: string) => void }) {
  const groups = useMemo(() => groupAlerts(alerts), [alerts])
  if (!groups.length) {
    return <p className="t-13 muted">These records carry no timestamps, so no timeline can be drawn.</p>
  }

  const min = groups.reduce((n, g) => Math.min(n, g.start), Infinity)
  const max = groups.reduce((n, g) => Math.max(n, g.end), min + 1000)
  const span = max - min
  const at = (ms: number) => Math.min(100, Math.max(0, ((ms - min) / span) * 100))
  const label = (ms: number) => {
    const text = when(new Date(ms).toISOString(), true)
    return span > 36 * 3600e3 ? text.slice(5, 16) : text.slice(11, 19)
  }

  return (
    <div className="lanes">
      <div className="lane-axis mono" aria-hidden="true">
        <span>{when(new Date(min).toISOString()).slice(0, 10)} UTC</span>
        <span className="lane-ticks">
          {[0, 0.25, 0.5, 0.75, 1].map(f => (
            <span key={f}>{label(min + span * f)}</span>
          ))}
        </span>
        <span />
      </div>
      {groups.map(g => {
        const first = g.alerts[0]
        const sources = new Set(g.alerts.map(a => a.source_ip)).size
        return (
          <button
            key={g.name}
            type="button"
            className="lane"
            onClick={() => open(first, g.alerts.length > 1 ? g.name : '')}
          >
            <span className="lane-label">
              <strong>{g.name}</strong>
              <span className="lane-meta">
                <StatusBadge level={sev(first)} />
                <span className="mono">{sources === 1 ? first.source_ip : `${sources.toLocaleString()} sources`}</span>
              </span>
            </span>
            <span className={`lane-track sev-${sev(first)}`} aria-hidden="true">
              <span className="lane-range" style={{ left: `${at(g.start)}%`, right: `${100 - at(g.end)}%` }} />
              {eventMarks(g).map(ms => (
                <span key={ms} className="lane-mark" style={{ left: `${at(ms)}%` }} />
              ))}
            </span>
            <span className="lane-count mono">
              {g.events.toLocaleString()} <span>{g.events === 1 ? 'event' : 'events'}</span>
            </span>
          </button>
        )
      })}
    </div>
  )
}

/** Only what the file told us; everything it did not is named once, not row by row. */
function Fields({ fields }: { fields: [label: string, value: string | null, mono?: boolean][] }) {
  const missing = fields.filter(([, v]) => !v?.toString().trim()).map(([label]) => label)
  return (
    <>
      <dl className="field-list">
        {fields.filter(([label]) => !missing.includes(label)).map(([label, value, mono]) => (
          <CopyField key={label} label={label} value={value} mono={mono} />
        ))}
      </dl>
      {missing.length > 0 && <p className="t-13 muted fields-note">Not in this file: {missing.join(', ')}</p>}
    </>
  )
}

export function OverviewView({
  report,
  open,
}: {
  report: Report
  open: (a: Alert, query?: string) => void
}) {
  const summary = useMemo(() => extractIncident(report), [report])
  const { primary, highestSeverity, counts, incomplete, skipped, plainText, victim, attacker, otherAttackers } = summary
  const cov = report.coverage

  const headline = highestSeverity
    ? `${report.alerts.length.toLocaleString()} ${report.alerts.length === 1 ? 'alert' : 'alerts'} found`
    : incomplete
      ? 'Incomplete check'
      : 'No threats found by these checks'

  const incidentText = useMemo(() => buildIncidentSummary(report), [report])

  return (
    <div className="overview">
      <section className="verdict" aria-label="Analysis verdict">
        <div className="verdict-main">
          <div className="verdict-headline">
            <h1>{headline}</h1>
            {!highestSeverity && !incomplete && <CleanBadge />}
            {incomplete && <IncompleteBadge />}
          </div>
          <p className="verdict-sub">
            {primary ? (
              <>
                Highest priority:{' '}
                <button type="button" className="inline-link" onClick={() => open(primary)}>
                  {title(primary)}
                </button>{' '}
                on <span className="mono">{primary.source_ip}</span>.{' '}
                {primary.action || ''}
              </>
            ) : incomplete ? (
              plainText
                ? 'This file was read as plain text, so only signature checks could run. Upload a structured log or packet capture for full analysis.'
                : skipped > 0
                  ? `${skippedText(skipped, cov?.format)} not understood and could not be checked.`
                  : 'The capture ends part way through a packet, so anything after that point is missing.'
            ) : (
              'See Detections for the exact checks that ran against this file.'
            )}
          </p>
        </div>
        <CopyButton
          text={incidentText}
          label="Copy incident summary"
          copiedLabel="Summary copied"
          className="btn"
        />
        {report.alerts.length > 0 && (
          <div className="tally">
            <div className="tally-bar" aria-hidden="true">
              {SEVERITIES.filter(s => counts[s]).map(s => (
                <span key={s} className={`sev-${s}`} style={{ flexGrow: counts[s] }} />
              ))}
            </div>
            <ul>
              {SEVERITIES.map(s => (
                <li key={s} className={`sev-${s}${counts[s] ? '' : ' none'}`}>
                  <strong>{counts[s].toLocaleString()}</strong> {SEV_LABEL[s]}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {!!report.incidents?.length && report.incidents.length < report.alerts.length && (
        <section className="panel" aria-label="Incidents">
          <div className="section-head">
            <h2>
              {report.alerts.length.toLocaleString()} alerts, {report.incidents.length.toLocaleString()}{' '}
              {report.incidents.length === 1 ? 'incident' : 'incidents'}
            </h2>
            <p>Alerts about the same computer or attacker, joined in the order they happened.</p>
          </div>
          <ul className="incidents">
            {report.incidents.slice(0, 5).map(inc => {
              const first = report.alerts.find(a => a.incident === inc.id)
              return (
                <li key={inc.id}>
                  <button type="button" className="incident" disabled={!first} onClick={() => first && open(first, inc.address)}>
                    <StatusBadge level={inc.severity} />
                    <span>
                      <strong className="mono">{inc.address}</strong>
                      <span className="incident-steps">{inc.steps.join(' → ')}</span>
                    </span>
                    <span className="muted">
                      {inc.alert_count.toLocaleString()} {inc.alert_count === 1 ? 'alert' : 'alerts'}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
          {report.incidents.length > 5 && (
            <p className="t-13 muted fields-note">
              The 5 most serious are shown. See Sources for the other {(report.incidents.length - 5).toLocaleString()}.
            </p>
          )}
        </section>
      )}

      {report.alerts.length > 0 && (
        <section className="panel timeline" aria-label="What happened">
          <div className="section-head">
            <h2>What happened</h2>
            <p>Each mark is a recorded event. Select a row for the evidence.</p>
          </div>
          <AlertTimeline alerts={report.alerts} open={open} />
        </section>
      )}

      <div className="facts">
        <section className="panel" aria-label="Victim details">
          <div className="section-head">
            <h2>Victim</h2>
            <p>Who was affected</p>
          </div>
          <Fields
            fields={[
              ['IP', victim.ip, true],
              ['MAC', victim.mac, true],
              ['Host name', victim.hostName],
              ['User account', victim.userAccount],
              ['Full name', victim.fullName],
            ]}
          />
        </section>

        <section className="panel" aria-label="Attacker details">
          <div className="section-head">
            <h2>Attacker</h2>
            <p>Where it came from</p>
          </div>
          <Fields
            fields={[
              ['IP', attacker.ip, true],
              ['Malware name', attacker.malware],
              ['C2 IP', attacker.c2Ip, true],
              ['C2 port', attacker.c2Port, true],
            ]}
          />
          {otherAttackers > 0 && (
            <p className="t-13 muted fields-note">
              This is the most serious one. {otherAttackers.toLocaleString()} more{' '}
              {otherAttackers === 1 ? 'source' : 'sources'} did the same; see Sources.
            </p>
          )}
        </section>
      {cov && (
        <section className="panel" aria-label="File coverage">
          <div className="section-head">
            <h2>What was read</h2>
            <p>How much of the file was checked</p>
          </div>
          <dl className="coverage-grid">
            <div className="coverage-item">
              <dt>File</dt>
              <dd className="mono">{cov.file}</dd>
            </div>
            <div className="coverage-item">
              <dt>Format</dt>
              <dd>{cov.format}</dd>
            </div>
            <div className="coverage-item">
              <dt>{cov.format !== 'Packet capture' ? 'Records understood' : cov.used == null ? 'Packets read' : 'Packets understood'}</dt>
              <dd className="mono">
                {(cov.used ?? cov.read ?? 0).toLocaleString()}
                {cov.used != null && cov.read != null && ` of ${cov.read.toLocaleString()}`}
              </dd>
            </div>
          </dl>
          {skipped > 0 && (
            <p className="coverage-notice">
              Incomplete check: {skippedText(skipped, cov.format)} not understood and could not be checked.
            </p>
          )}
          {!!cov.untimed && (
            <p className="coverage-notice">
              {cov.untimed.toLocaleString()} records had no readable date. Failed logins among them were still counted,
              but timing checks may have missed activity. Use dates like 2026-12-25 14:30:00.
            </p>
          )}
          {cov.truncated && (
            <p className="coverage-notice">
              Incomplete check: the capture ends part way through a packet. Everything before that point was checked.
            </p>
          )}
          {plainText && (
            <p className="coverage-notice">
              Incomplete check: unstructured plain text allows signature checks only. Login and traffic analysis require a structured log or packet capture.
            </p>
          )}
        </section>
      )}
      </div>
    </div>
  )
}
