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
    <div className="field start">
      <section className="progress-card" role="status" aria-live="polite">
          <h1>{uploading ? `Uploading ${fileName}` : `Analysing ${fileName}`}</h1>
          
        <div className="progress-track" aria-hidden="true">
          {uploading ? (
            <div className="progress-fill" style={{ transform: `scaleX(${ratio})` }} />
          ) : (
            <div className="progress-fill indeterminate" />
          )}
        </div>
        <p className="field-sub">
          {uploading
            ? `${pct}%, ${formatBytes(progress.loaded)} of ${formatBytes(progress.total)}`
            : 'Large captures can take a minute.'}
        </p>
        <button type="button" className="btn on-field" onClick={onCancel}>
          Cancel
        </button>
      </section>
    </div>
  )
}
