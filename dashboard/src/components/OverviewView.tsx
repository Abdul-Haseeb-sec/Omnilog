import type { Alert, Report } from '../lib'
import {
  SEVERITIES,
  SEV_LABEL,
  buildIncidentSummary,
  extractIncident,
  sev,
  title,
  when,
} from '../lib'
import { CopyButton, CopyField } from './CopyValue'
import { CleanBadge, IncompleteBadge, StatusBadge } from './StatusBadge'

function AlertTimeline({ alerts, open }: { alerts: Alert[]; open: (a: Alert) => void }) {
  const timed = alerts.filter(a => a.time_known !== false && a.window_start)
  if (!timed.length) {
    return <p className="t-13 muted">These records carry no timestamps, so no timeline can be drawn.</p>
  }

  const starts = timed.map(a => Date.parse(a.window_start)).filter(Number.isFinite)
  const ends = timed.map(a => Date.parse(a.window_end || a.window_start)).filter(Number.isFinite)
  if (!starts.length) {
    return <p className="t-13 muted">These records carry no valid timestamps, so no timeline can be drawn.</p>
  }

  const min = Math.min(...starts)
  const max = Math.max(...ends, min + 1000)
  const span = Math.max(max - min, 1000)
  const shown = timed.slice(0, 12)

  return (
    <div>
      <div className="timeline-list">
        {shown.map((a, i) => {
          const s = Date.parse(a.window_start)
          const e = Date.parse(a.window_end || a.window_start)
          const left = ((s - min) / span) * 100
          const width = ((Math.max(e, s) - s) / span) * 100
          return (
            <button key={`${a.source_ip}-${i}`} type="button" className="timeline-row" onClick={() => open(a)}>
              <span className="timeline-label">
                <strong>{title(a)}</strong>
                <span className="mono">{a.source_ip}</span>
              </span>
              <span className="timeline-track" aria-hidden="true">
                <span className="timeline-rail" />
                <span
                  className={`timeline-bar bar-${sev(a)}`}
                  style={{
                    left: `min(${left}%, calc(100% - 8px))`,
                    width: `max(8px, ${width}%)`,
                  }}
                />
              </span>
              <span className="timeline-count">
                {a.event_count.toLocaleString()} {a.event_count === 1 ? 'event' : 'events'}
              </span>
            </button>
          )
        })}
      </div>
      <div className="timeline-axis mono">
        <span>{when(new Date(min).toISOString())}</span>
        <span>{when(new Date(min + span).toISOString())} UTC</span>
      </div>
      {timed.length > shown.length && (
        <p className="t-13 muted" style={{ marginTop: 12 }}>
          Showing the {shown.length} highest-severity alerts of {timed.length.toLocaleString()}. Every row is in Alerts.
        </p>
      )}
    </div>
  )
}

export function OverviewView({
  report,
  open,
}: {
  report: Report
  open: (a: Alert) => void
}) {
  const summary = extractIncident(report)
  const { primary, highestSeverity, counts, incomplete, skipped, plainText, victim, attacker } = summary
  const cov = report.coverage

  const bannerTone = highestSeverity
    ? `is-${highestSeverity}`
    : incomplete
      ? 'is-incomplete'
      : 'is-ok'

  const headline = highestSeverity
    ? `${report.alerts.length.toLocaleString()} ${report.alerts.length === 1 ? 'alert' : 'alerts'} found`
    : incomplete
      ? 'Incomplete check'
      : 'No threats found by these checks'

  const incidentText = buildIncidentSummary(report)

  return (
    <div className="overview-stack">
      <section className={`verdict-banner ${bannerTone}`} aria-label="Analysis verdict">
        <div className="verdict-main">
          <div className="verdict-headline">
            {highestSeverity ? (
              <StatusBadge level={highestSeverity} />
            ) : incomplete ? (
              <IncompleteBadge />
            ) : (
              <CleanBadge />
            )}
            {highestSeverity && incomplete && <IncompleteBadge />}
          </div>
          <h1>{headline}</h1>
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
                : `${skipped.toLocaleString()} ${skipped === 1 ? 'line was' : 'lines were'} not understood and could not be checked.`
            ) : (
              'See Detections for the exact checks that ran against this file.'
            )}
          </p>
          {report.alerts.length > 0 && (
            <div className="verdict-counts">
              {SEVERITIES.map(s => (
                <span key={s} className="verdict-count-item">
                  <span className="status-dot" style={{ background: `var(--st-${s})` }} aria-hidden="true" />
                  <strong>{counts[s].toLocaleString()}</strong>
                  <span>{SEV_LABEL[s]}</span>
                </span>
              ))}
            </div>
          )}
        </div>
        <CopyButton
          text={incidentText}
          label="Copy incident summary"
          copiedLabel="Summary copied"
          className="btn"
        />
      </section>

      <div className="actors-grid">
        <section className="panel" aria-label="Victim details">
          <div className="section-head">
            <h2>Victim</h2>
            <p>Host and account from alert context</p>
          </div>
          <dl className="field-list">
            <CopyField label="IP" value={victim.ip} mono />
            <CopyField label="MAC" value={victim.mac} mono />
            <CopyField label="Host name" value={victim.hostName} />
            <CopyField label="User account" value={victim.userAccount} />
            <CopyField label="Full name" value={victim.fullName} />
          </dl>
        </section>

        <section className="panel" aria-label="Attacker details">
          <div className="section-head">
            <h2>Attacker</h2>
            <p>Malware and command server</p>
          </div>
          <dl className="field-list">
            <CopyField label="Malware name" value={attacker.malware} />
            <CopyField label="C2 IP" value={attacker.c2Ip} mono />
            <CopyField label="C2 port" value={attacker.c2Port} mono />
          </dl>
        </section>
      </div>

      {report.alerts.length > 0 && (
        <section className="panel" aria-label="Timeline of alerts">
          <div className="section-head">
            <h2>Timeline of alerts</h2>
            <p>Select a row to open full evidence</p>
          </div>
          <AlertTimeline alerts={report.alerts} open={open} />
        </section>
      )}

      {cov && (
        <section className="panel" aria-label="File coverage">
          <div className="section-head">
            <h2>What was read</h2>
          </div>
          <dl className="coverage-grid">
            <div className="coverage-item">
              <dt>File</dt>
              <dd className="mono t-13">{cov.file}</dd>
            </div>
            <div className="coverage-item">
              <dt>Format</dt>
              <dd>{cov.format}</dd>
            </div>
            <div className="coverage-item">
              <dt>{cov.used == null ? 'Packets read' : 'Records understood'}</dt>
              <dd className="mono t-13">
                {(cov.used ?? cov.read ?? 0).toLocaleString()}
                {cov.used != null && cov.read != null && ` of ${cov.read.toLocaleString()}`}
              </dd>
            </div>
          </dl>
          {skipped > 0 && (
            <p className="coverage-notice">
              Incomplete check: {skipped.toLocaleString()} {skipped === 1 ? 'line was' : 'lines were'} not understood and {skipped === 1 ? 'was' : 'were'} not checked.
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
  )
}
