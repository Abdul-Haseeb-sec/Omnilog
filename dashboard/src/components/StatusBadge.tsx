import type { Severity } from '../lib'
import { SEV_LABEL } from '../lib'

export function StatusBadge({ level }: { level: Severity }) {
  return (
    <span className={`status-badge st-${level}`}>
      <span className="status-dot" aria-hidden="true" />
      {SEV_LABEL[level]}
    </span>
  )
}
