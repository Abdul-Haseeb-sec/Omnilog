import { useMemo } from 'react'
import type { Alert, Report } from '../lib'
import {
  SEVERITIES,
  SEV_LABEL,
  buildIncidentSummary,
  ctxValue,
  extractIncident,
  sev,
  skippedText,
  title,
  when,
} from '../lib'
import { CopyButton, CopyText } from './CopyValue'
import { StatusBadge } from './StatusBadge'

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
  return [...groups.values()].sort((a, b) => a.start - b.start)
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
    return <p className="muted center">These records have no times, so there is no timeline.</p>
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
      <div className="lane-axis" aria-hidden="true">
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
                <span>{sources === 1 ? first.source_ip : `${sources.toLocaleString()} sources`}</span>
              </span>
            </span>
            <span className={`lane-track sev-${sev(first)}`} aria-hidden="true">
              <span className="lane-range" style={{ left: `${at(g.start)}%`, right: `${100 - at(g.end)}%` }} />
              {eventMarks(g).map(ms => (
                <span key={ms} className="lane-mark" style={{ left: `${at(ms)}%` }} />
              ))}
            </span>
            <span className="lane-count">
              {g.events.toLocaleString()} <span>{g.events === 1 ? 'event' : 'events'}</span>
            </span>
          </button>
        )
      })}
    </div>
  )
}

type Detail = [label: string, value: string | null]

/** One side of the incident: the name that identifies it, then what else the file told us */
function Party({ role, details }: { role: string; details: Detail[] }) {
  const known = details.filter((d): d is [string, string] => !!d[1]?.trim())
  const [name, ...rest] = known
  return (
    <section className="party" aria-label={role}>
      <h2>{role}</h2>
      {name ? (
        <p className="party-name">
          <CopyText label={name[0]} value={name[1]} />
        </p>
      ) : (
        <p className="party-name unknown">Not identified</p>
      )}
      {rest.length > 0 && (
        <ul>
          {rest.map(([label, value]) => (
            <li key={label}>
              <CopyText label={label} value={value} />
            </li>
          ))}
        </ul>
      )}
    </section>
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
  const { primary, counts, incomplete, skipped, plainText, victim, attacker, otherAttackers } = summary
  const cov = report.coverage
  const incidentText = useMemo(() => buildIncidentSummary(report), [report])

  const malware = primary && ctxValue(primary, 'Malware')
  const headline = primary
    ? malware
      ? `${malware} found on ${victim.hostName ?? victim.ip ?? primary.source_ip}`
      : title(primary)
    : incomplete
      ? 'Only part of this file was checked'
      : 'No threats found'

  // Anything that was not checked is said up front, never left to a footnote
  const notices = [
    skipped > 0 && `${skippedText(skipped, cov?.format)} not understood and could not be checked.`,
    cov?.truncated && 'The capture ends part way through a packet. Everything before that was checked.',
    plainText && 'Read as plain text, so only signature checks ran. Use a structured log or packet capture for a full check.',
    !!cov?.untimed && `${cov.untimed.toLocaleString()} records had no readable date, so timing checks may have missed activity.`,
  ].filter((n): n is string => !!n)

  const incidents = report.incidents ?? []
  const plural = (n: number, word: string) => `${n.toLocaleString()} ${n === 1 ? word : `${word}s`}`
  const unit = cov?.format === 'Packet capture' ? 'packets' : 'records'

  return (
    <>
      <section className={`field verdict${primary ? '' : ' quiet'}`} aria-label="Analysis verdict">
        {primary && <p className="field-level">{SEV_LABEL[sev(primary)]}</p>}
        <h1>{headline}</h1>
        <p className="field-sub">{primary ? primary.action : incomplete ? null : 'None of the checks raised an alert.'}</p>
        {primary && (
          <div className="field-actions">
            <button type="button" className="btn on-field solid" onClick={() => open(primary)}>
              See the evidence
            </button>
            <CopyButton text={incidentText} label="Copy summary" copiedLabel="Summary copied" className="btn on-field" />
          </div>
        )}
        {primary && (
          <div className="versus">
            <Party
              role="Victim"
              details={[
                ['host name', victim.hostName],
                ['IP address', victim.ip],
                ['user', victim.fullName ?? victim.userAccount],
                ['user account', victim.fullName ? victim.userAccount : null],
                ['MAC address', victim.mac],
              ]}
            />
            <div className="versus-link">
              <span className="versus-line" aria-hidden="true" />
              {primary.time_known !== false && <time>{when(primary.window_start, true).slice(0, 16)} UTC</time>}
            </div>
            <Party
              role="Attacker"
              details={[
                ['IP address', attacker.ip ?? attacker.c2Ip],
                ['malware', attacker.malware],
                ['control server', attacker.c2Ip && attacker.c2Ip !== attacker.ip && attacker.ip ? attacker.c2Ip : null],
                ['port', attacker.c2Port && `Port ${attacker.c2Port}`],
                ['other sources', otherAttackers > 0 ? `and ${plural(otherAttackers, 'other source')}` : null],
              ]}
            />
          </div>
        )}
      </section>

      <div className="page overview">
        {notices.length > 0 && (
          <div className="coverage-notice" role="note">
            <strong>Incomplete check</strong>
            {notices.map(n => (
              <p key={n}>{n}</p>
            ))}
          </div>
        )}

        {report.alerts.length > 0 && (
          <section aria-label="What happened">
            <div className="section-head">
              <h2>
                {incidents.length === 1 && report.alerts.length > 1
                  ? `${plural(report.alerts.length, 'alert')}, 1 incident`
                  : 'What happened'}
              </h2>
              <ul className="tally">
                {SEVERITIES.filter(s => counts[s]).map(s => (
                  <li key={s} className={`sev-${s}`}>
                    <strong>{counts[s].toLocaleString()}</strong> {SEV_LABEL[s].toLowerCase()}
                  </li>
                ))}
              </ul>
            </div>
            <AlertTimeline alerts={report.alerts} open={open} />
          </section>
        )}

        {incidents.length > 1 && incidents.length < report.alerts.length && (
          <section aria-label="Incidents">
            <div className="section-head">
              <h2>
                {plural(report.alerts.length, 'alert')}, {plural(incidents.length, 'incident')}
              </h2>
            </div>
            <ul className="incidents">
              {incidents.slice(0, 5).map(inc => {
                const first = report.alerts.find(a => a.incident === inc.id)
                return (
                  <li key={inc.id}>
                    <button type="button" className="incident" disabled={!first} onClick={() => first && open(first, inc.address)}>
                      <span className="incident-top">
                        <StatusBadge level={inc.severity} />
                        <strong>{inc.address}</strong>
                      </span>
                      <span className="steps">
                        {inc.steps.map(step => (
                          <span key={step}>{step}</span>
                        ))}
                      </span>
                    </button>
                  </li>
                )
              })}
            </ul>
            {incidents.length > 5 && <p className="muted center">{plural(incidents.length - 5, 'more incident')} in Sources</p>}
          </section>
        )}

        {cov && (
          <p className="coverage muted center">
            Checked {(cov.used ?? cov.read ?? 0).toLocaleString()}
            {cov.used != null && cov.read != null && ` of ${cov.read.toLocaleString()}`} {unit} in {cov.file}
          </p>
        )}
      </div>
    </>
  )
}
