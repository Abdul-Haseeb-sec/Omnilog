import { useState } from 'react'
import { AlertCircle, Upload, X } from 'lucide-react'
import type { Run } from '../lib'
import { PageHead } from './PageHead'
import { when } from '../lib'

export function StartScreen({
  onChoose,
  onDropFile,
  onSample,
  error,
  onDismissError,
  disabled,
  recent,
  maxMb,
  onOpenRun,
}: {
  onChoose: () => void
  onDropFile: (file: File) => void
  onSample: () => void
  error: string | null
  onDismissError: () => void
  disabled: boolean
  recent: Run[]
  maxMb: number
  onOpenRun: (id: string) => void
}) {
  const [over, setOver] = useState(false)

  return (
    <div className="start-wrap">
      <PageHead
        title="Analyse a capture or log"
        note="OmniLog looks for attacks, then shows who was hit, by whom, and the lines that prove it."
      />
      <section
        className={`drop-card${over ? ' is-over' : ''}`}
        aria-label="Upload capture or log file"
        onDragOver={e => {
          e.preventDefault()
          e.stopPropagation()
          setOver(true)
        }}
        onDragLeave={e => {
          e.stopPropagation()
          if (!e.currentTarget.contains(e.relatedTarget as Node)) setOver(false)
        }}
        onDrop={e => {
          e.preventDefault()
          e.stopPropagation()
          setOver(false)
          const f = e.dataTransfer.files[0]
          if (f && !disabled) onDropFile(f)
        }}
      >
        <Upload size={28} strokeWidth={1.5} aria-hidden="true" />
        <p className="drop-title">Drop a file here</p>
        <div className="drop-actions">
          <button type="button" className="btn primary lg" disabled={disabled} onClick={onChoose}>
            Choose file
          </button>
          <button type="button" className="btn ghost" disabled={disabled} onClick={onSample}>
            Try sample auth log
          </button>
        </div>
      </section>

      {error && (
        <div className="start-error" role="alert">
          <AlertCircle size={16} aria-hidden="true" />
          <span>{error}</span>
          <button type="button" className="icon-btn" aria-label="Dismiss error" onClick={onDismissError}>
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      )}

      <dl className="reads">
        <div>
          <dt>Packet captures</dt>
          <dd>pcap, pcapng, cap, and gz copies of them</dd>
        </div>
        <div>
          <dt>Logs</dt>
          <dd>Linux auth and syslog, Apache, nginx, Zeek, Suricata, csv, json, txt</dd>
        </div>
        <div>
          <dt>Windows events</dt>
          <dd>Event Viewer files saved as XML, or JSON exports</dd>
        </div>
        <div>
          <dt>Largest file</dt>
          <dd>{maxMb} MB</dd>
        </div>
      </dl>

      {recent.length > 0 && (
        <section className="recent" aria-labelledby="recent-title">
          <h2 id="recent-title">Recent analyses</h2>
          <ul>
            {recent.slice(0, 5).map(r => (
              <li key={r.id}>
                <button type="button" className="recent-row" onClick={() => onOpenRun(r.id)}>
                  <span className="mono recent-file">{r.file || r.id}</span>
                  <span className="muted">
                    {r.alert_count === 0 ? 'No alerts' : `${r.alert_count.toLocaleString()} ${r.alert_count === 1 ? 'alert' : 'alerts'}`}
                  </span>
                  <span className="mono muted">{when(r.timestamp).slice(0, 16)}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  )
}
