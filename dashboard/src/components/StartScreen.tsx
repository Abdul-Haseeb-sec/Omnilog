import { useState } from 'react'
import { AlertCircle, Upload, X } from 'lucide-react'
import type { Run } from '../lib'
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
  demo,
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
  demo: boolean
  onOpenRun: (id: string) => void
}) {
  const [over, setOver] = useState(false)

  return (
    <>
      <div className="field start">
      <h1>See the attack inside a file</h1>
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
        <Upload size={30} strokeWidth={1.5} aria-hidden="true" />
        <p className="drop-title">Drop a capture or log here</p>
        <div className="drop-actions">
          <button type="button" className="btn on-field solid" disabled={disabled} onClick={onChoose}>
            Choose file
          </button>
          <button type="button" className="btn on-field" disabled={disabled} onClick={onSample}>
            Try a sample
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

      <p className="field-sub">
        Packet captures, Zeek, Suricata, Windows, Linux and web server logs, up to {maxMb} MB
      </p>
      {demo && (
        <p className="field-sub">
          Public demo: files are analysed on a Vercel server and not saved. Don't upload private data.{' '}
          <a href="https://github.com/Abdul-Haseeb-sec/Omnilog">Run it yourself</a> for bigger files.
        </p>
      )}
      </div>

      {recent.length > 0 && (
        <section className="page recent" aria-labelledby="recent-title">
          <h2 id="recent-title">Recent</h2>
          <ul>
            {recent.slice(0, 5).map(r => (
              <li key={r.id}>
                <button type="button" className="recent-row" onClick={() => onOpenRun(r.id)}>
                  <span className="recent-file">{r.file || r.id}</span>
                  <span className="muted">
                    {r.alert_count === 0 ? 'No alerts' : `${r.alert_count.toLocaleString()} ${r.alert_count === 1 ? 'alert' : 'alerts'}`}
                  </span>
                  <span className="muted">{when(r.timestamp).slice(0, 16)}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      )}
    </>
  )
}
