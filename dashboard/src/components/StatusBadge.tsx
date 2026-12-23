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

export function CleanBadge() {
  return (
    <span className="status-badge st-ok">
      <span className="status-dot" aria-hidden="true" />
      No threats found
    </span>
  )
}

export function IncompleteBadge() {
  return (
    <span className="status-badge st-incomplete">
      <span className="status-dot" aria-hidden="true" />
      Incomplete check
    </span>
  )
}
