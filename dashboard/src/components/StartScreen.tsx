import { useState } from 'react'
import { AlertCircle, Upload, X } from 'lucide-react'
import { ACCEPTED_TYPES_TEXT, MAX_UPLOAD_MB } from '../lib'

export function StartScreen({
  onChoose,
  onDropFile,
  onSample,
  error,
  onDismissError,
  disabled,
}: {
  onChoose: () => void
  onDropFile: (file: File) => void
  onSample: () => void
  error: string | null
  onDismissError: () => void
  disabled: boolean
}) {
  const [over, setOver] = useState(false)

  return (
    <div className="start-wrap">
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
        <div className="drop-icon" aria-hidden="true">
          <Upload size={22} strokeWidth={1.75} />
        </div>
        <h1>Drop a capture or log</h1>
        <div className="drop-actions">
          <button type="button" className="btn primary lg" disabled={disabled} onClick={onChoose}>
            Choose file
          </button>
          <button type="button" className="btn ghost" disabled={disabled} onClick={onSample}>
            Try sample auth log
          </button>
        </div>
        <div className="drop-meta">
          <span>Accepted: {ACCEPTED_TYPES_TEXT}</span>
          <span>Maximum file size: {MAX_UPLOAD_MB} MB</span>
        </div>
      </section>

      {error && (
        <div className="start-error" role="alert">
          <div style={{ display: 'flex', gap: 10, alignItems: 'flex-start' }}>
            <AlertCircle size={16} style={{ marginTop: 2, flexShrink: 0 }} aria-hidden="true" />
            <span>{error}</span>
          </div>
          <button type="button" className="icon-btn" style={{ width: 24, height: 24 }} aria-label="Dismiss error" onClick={onDismissError}>
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  )
}
