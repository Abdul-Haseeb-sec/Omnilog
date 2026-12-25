import type { UploadProgress } from '../lib'
import { formatBytes } from '../lib'

export function AnalysingScreen({
  fileName,
  progress,
  onCancel,
}: {
  fileName: string
  progress: UploadProgress
  onCancel: () => void
}) {
  const uploading = progress.phase === 'uploading'
  const ratio = progress.total > 0 ? Math.min(1, Math.max(0, progress.loaded / progress.total)) : 0
  const pct = Math.round(ratio * 100)

  return (
    <div className="start-wrap">
      <section className="progress-card" role="status" aria-live="polite">
        <div className="progress-head">
          <h1>{uploading ? `Uploading ${fileName}` : `Analysing ${fileName}`}</h1>
          {uploading && <span className="progress-pct">{pct}%</span>}
        </div>
        <div className="progress-track" aria-hidden="true">
          {uploading ? (
            <div className="progress-fill" style={{ transform: `scaleX(${ratio})` }} />
          ) : (
            <div className="progress-fill indeterminate" />
          )}
        </div>
        <p className="t-13 muted">
          {uploading
            ? `${formatBytes(progress.loaded)} of ${formatBytes(progress.total)}`
            : 'Running checks on the server. Larger captures can take a minute.'}
        </p>
        <button type="button" className="btn" onClick={onCancel}>
          Cancel
        </button>
      </section>
    </div>
  )
}
