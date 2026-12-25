import { useEffect, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { MISSING } from '../lib'

export function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = 'copy-btn',
  describe,
}: {
  text: string
  label?: string
  copiedLabel?: string
  className?: string
  /** Spoken name when "Copy" alone would not say what is copied */
  describe?: string
}) {
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    if (!copied) return
    const id = window.setTimeout(() => setCopied(false), 1600)
    return () => window.clearTimeout(id)
  }, [copied])

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
    } catch {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      try {
        document.execCommand('copy')
        setCopied(true)
      } finally {
        document.body.removeChild(ta)
      }
    }
  }

  return (
    <button
      type="button"
      className={`${className}${copied ? ' copied' : ''}`}
      onClick={onCopy}
      aria-label={copied ? copiedLabel : (describe ?? label)}
    >
      {copied ? <Check size={14} aria-hidden="true" /> : <Copy size={14} aria-hidden="true" />}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  )
}

export function CopyField({
  label,
  value,
  mono = false,
}: {
  label: string
  value: string | null | undefined
  mono?: boolean
}) {
  const present = value != null && String(value).trim() !== ''
  return (
    <div className="field-row">
      <dt>{label}</dt>
      <dd className={present ? (mono ? 'mono' : undefined) : 'missing'}>
        {present ? value : MISSING}
      </dd>
      {present ? <CopyButton text={String(value)} describe={`Copy ${label}`} /> : <span aria-hidden="true" />}
    </div>
  )
}
