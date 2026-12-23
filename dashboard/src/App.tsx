import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { Download, FileJson, FileSpreadsheet, Moon, Settings, Sun, Trash2, Upload } from 'lucide-react'
import type { Alert, Report, Run, Severity, UploadProgress, Verdict } from './lib'
import {
  KEY,
  MAX_UPLOAD_BYTES,
  MAX_UPLOAD_MB,
  SEVERITIES,
  VERDICT_LABEL,
  api,
  download,
  formatBytes,
  readKey,
  sampleFile,
  sev,
  toCsv,
  uploadReport,
  when,
} from './lib'
import { Alerts, Detections, Overview, Sources } from './views'
import { AnalysingScreen } from './components/AnalysingScreen'
import { EmptyState } from './components/EmptyState'
import { StartScreen } from './components/StartScreen'

const TABS = ['Overview', 'Alerts', 'Sources', 'Detections', 'Intel', 'History'] as const
type Tab = (typeof TABS)[number]
type Intel = Record<string, { classification: Verdict; source?: string }>

const order = (r: Report): Report => ({
  ...r,
  alerts: [...r.alerts].sort(
    (a, b) =>
      SEVERITIES.indexOf(sev(a) as Severity) - SEVERITIES.indexOf(sev(b) as Severity) ||
      b.event_count - a.event_count,
  ),
})

const savedTheme = () => {
  try {
    return localStorage.getItem('theme')
  } catch {
    return null
  }
}

export default function App() {
  const [report, setReport] = useState<Report | null>(null)
  const [tab, setTab] = useState<Tab>('Overview')
  const [selected, setSelected] = useState<Alert | null>(null)
  const [busyFile, setBusyFile] = useState('')
  const [progress, setProgress] = useState<UploadProgress>({ phase: 'uploading', loaded: 0, total: 1 })
  const [message, setMessage] = useState<{ text: string; bad?: boolean } | null>(null)
  const [startError, setStartError] = useState<string | null>(null)
  const [intel, setIntel] = useState<Intel>({})
  const [runs, setRuns] = useState<Run[]>([])
  const [dragging, setDragging] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [theme, setTheme] = useState(
    () => savedTheme() || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
  )

  const fileInput = useRef<HTMLInputElement>(null)
  const settingsDialog = useRef<HTMLDialogElement>(null)
  const exportWrap = useRef<HTMLDivElement>(null)
  const navRef = useRef<HTMLElement>(null)
  const tabRefs = useRef<Partial<Record<Tab, HTMLButtonElement | null>>>({})
  const scrollByTab = useRef<Partial<Record<Tab, number>>>({})
  const [indicator, setIndicator] = useState({ x: 0, width: 0, ready: false })

  useEffect(() => {
    document.documentElement.dataset.theme = theme
    try {
      localStorage.setItem('theme', theme)
    } catch {
      /* private mode */
    }
  }, [theme])

  useEffect(() => {
    if (!exportOpen) return
    const onDown = (e: MouseEvent) => {
      if (!exportWrap.current?.contains(e.target as Node)) setExportOpen(false)
    }
    window.addEventListener('mousedown', onDown)
    return () => window.removeEventListener('mousedown', onDown)
  }, [exportOpen])

  const measureIndicator = useCallback(() => {
    const el = tabRefs.current[tab]
    if (!el || !navRef.current) return
    setIndicator({ x: el.offsetLeft, width: el.offsetWidth, ready: true })
  }, [tab])

  useLayoutEffect(() => {
    measureIndicator()
    window.addEventListener('resize', measureIndicator)
    return () => window.removeEventListener('resize', measureIndicator)
  }, [measureIndicator, report])

  const fail = useCallback((e: unknown, onStart = false) => {
    const text = e instanceof Error ? e.message : String(e)
    if (onStart) setStartError(text)
    else setMessage({ text, bad: true })
  }, [])

  const analyse = useCallback(
    async (f: File) => {
      setMessage(null)
      setStartError(null)
      if (f.size > MAX_UPLOAD_BYTES) {
        const msg = `${f.name} is ${formatBytes(f.size)}. The maximum upload size is ${MAX_UPLOAD_MB} MB.`
        if (report) setMessage({ text: msg, bad: true })
        else setStartError(msg)
        return
      }
      setBusyFile(f.name)
      setProgress({ phase: 'uploading', loaded: 0, total: f.size || 1 })
      try {
        const res = await uploadReport(f, setProgress)
        setReport(order(res))
        setSelected(null)
        scrollByTab.current = {}
        setTab('Overview')
        window.scrollTo(0, 0)
      } catch (e) {
        fail(e, !report)
      } finally {
        setBusyFile('')
      }
    },
    [fail, report],
  )

  const go = useCallback(
    (next: Tab) => {
      if (next === tab) return
      scrollByTab.current[tab] = window.scrollY
      setTab(next)
      setMessage(null)
      if (next === 'Intel') api<Intel>('/threat_intel').then(setIntel).catch(e => fail(e))
      if (next === 'History') api<Run[]>('/reports').then(setRuns).catch(e => fail(e))
      requestAnimationFrame(() => {
        window.scrollTo(0, scrollByTab.current[next] ?? 0)
      })
    },
    [tab, fail],
  )

  const openAlert = useCallback(
    (a: Alert) => {
      scrollByTab.current[tab] = window.scrollY
      setSelected(a)
      setTab('Alerts')
      requestAnimationFrame(() => window.scrollTo(0, 0))
    },
    [tab],
  )

  const tag = async (ip: string, classification: Verdict) => {
    try {
      await api('/mark_intel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, classification }),
      })
      if (report) {
        const alerts = report.alerts.map(a =>
          a.source_ip === ip ? { ...a, classification, classification_source: 'Manual Tag' } : a,
        )
        const idx = selected ? report.alerts.indexOf(selected) : 0
        setReport({ ...report, alerts })
        setSelected(alerts[Math.max(idx, 0)])
      }
      setMessage({ text: `${ip} marked ${VERDICT_LABEL[classification].toLowerCase()}. Future analyses will use this.` })
    } catch (e) {
      fail(e)
    }
  }

  const forget = async (ip: string) => {
    try {
      await api(`/threat_intel/${ip}`, { method: 'DELETE' })
      setIntel(({ [ip]: _removed, ...rest }) => rest)
    } catch (e) {
      fail(e)
    }
  }

  const loadRun = (id: string) => {
    api<Report>(`/reports/${id}`)
      .then(r => {
        setReport(order(r))
        setSelected(null)
        scrollByTab.current = {}
        setTab('Overview')
        window.scrollTo(0, 0)
      })
      .catch(e => fail(e))
  }

  const showReportTabs = Boolean(report)

  return (
    <div
      className="app"
      onDragOver={e => {
        e.preventDefault()
        if (report || tab === 'Intel' || tab === 'History') setDragging(true)
      }}
      onDragLeave={e => {
        if (!e.currentTarget.contains(e.relatedTarget as Node)) setDragging(false)
      }}
      onDrop={e => {
        e.preventDefault()
        setDragging(false)
        const f = e.dataTransfer.files[0]
        if (f && !busyFile) analyse(f)
      }}
    >
      <header className="topbar">
        <div className="topbar-inner">
          <span className="brand">
            <span className="brand-mark" aria-hidden="true" />
            OmniLog
          </span>

          {showReportTabs && (
            <nav ref={navRef} className="segmented" aria-label="Sections">
              <span
                className="seg-indicator"
                aria-hidden="true"
                style={{
                  width: indicator.width || 0,
                  transform: `translateX(${indicator.x}px)`,
                  opacity: indicator.ready ? 1 : 0,
                }}
              />
              {TABS.map(t => (
                <button
                  key={t}
                  ref={el => { tabRefs.current[t] = el }}
                  type="button"
                  className="seg-btn"
                  aria-current={tab === t ? 'page' : undefined}
                  onClick={() => go(t)}
                >
                  <span>{t}</span>
                  {t === 'Alerts' && report && <span className="seg-count">{report.alerts.length}</span>}
                </button>
              ))}
            </nav>
          )}

          <div className="tools">
            {report && (
              <>
                <div ref={exportWrap} className="menu-wrap">
                  <button
                    type="button"
                    className="btn"
                    aria-expanded={exportOpen}
                    aria-haspopup="menu"
                    onClick={() => setExportOpen(o => !o)}
                  >
                    <Download size={14} aria-hidden="true" />
                    Export
                  </button>
                  {exportOpen && (
                    <div className="menu-pop" role="menu">
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          download('omnilog-alerts.csv', 'text/csv', toCsv(report.alerts))
                          setExportOpen(false)
                        }}
                      >
                        <FileSpreadsheet size={14} aria-hidden="true" />
                        Export CSV
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => {
                          download('omnilog-report.json', 'application/json', JSON.stringify(report, null, 2))
                          setExportOpen(false)
                        }}
                      >
                        <FileJson size={14} aria-hidden="true" />
                        Export JSON
                      </button>
                    </div>
                  )}
                </div>
                <button
                  type="button"
                  className="btn primary"
                  disabled={!!busyFile}
                  onClick={() => fileInput.current?.click()}
                >
                  <Upload size={14} aria-hidden="true" />
                  Analyse file
                </button>
              </>
            )}

            <button
              type="button"
              className="icon-btn"
              aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
              onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
            >
              {theme === 'dark' ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}
            </button>
            <button
              type="button"
              className="icon-btn"
              aria-label="Settings"
              onClick={() => settingsDialog.current?.showModal()}
            >
              <Settings size={17} aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <input
        ref={fileInput}
        type="file"
        hidden
        onChange={e => {
          const f = e.target.files?.[0]
          if (f) analyse(f)
          e.target.value = ''
        }}
      />

      {message && (
        <div className={`toast-bar${message.bad ? ' bad' : ''}`} role="alert">
          <span>{message.text}</span>
          <button type="button" className="btn ghost" style={{ height: 28 }} onClick={() => setMessage(null)}>
            Dismiss
          </button>
        </div>
      )}

      <main>
        {busyFile ? (
          <AnalysingScreen fileName={busyFile} progress={progress} />
        ) : !report ? (
          <StartScreen
            onChoose={() => fileInput.current?.click()}
            onDropFile={analyse}
            onSample={() => analyse(sampleFile())}
            error={startError}
            onDismissError={() => setStartError(null)}
            disabled={!!busyFile}
          />
        ) : (
          <>
            <div className="tab-panel" hidden={tab !== 'Overview'}>
              <Overview report={report} open={openAlert} />
            </div>
            <div className="tab-panel" hidden={tab !== 'Alerts'}>
              <Alerts alerts={report.alerts} selected={selected} select={setSelected} tag={tag} active={tab === 'Alerts'} />
            </div>
            <div className="tab-panel" hidden={tab !== 'Sources'}>
              <Sources alerts={report.alerts} open={openAlert} />
            </div>
            <div className="tab-panel" hidden={tab !== 'Detections'}>
              <Detections checks={report.checks ?? []} alerts={report.alerts} />
            </div>
            <div className="tab-panel" hidden={tab !== 'Intel'}>
              {Object.keys(intel).length === 0 ? (
                <EmptyState
                  title="No saved intel tags"
                  description="Mark an IP address as malicious or safe from an alert detail panel and it will appear here."
                />
              ) : (
                <div className="data-table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Address</th>
                        <th>Verdict</th>
                        <th>Source</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(intel).map(([ip, v]) => (
                        <tr key={ip}>
                          <td className="mono">{ip}</td>
                          <td>{VERDICT_LABEL[v.classification]}</td>
                          <td className="muted">{v.source || 'Manual Tag'}</td>
                          <td style={{ textAlign: 'right' }}>
                            <button
                              type="button"
                              className="icon-btn"
                              aria-label={`Remove ${ip}`}
                              onClick={() => forget(ip)}
                            >
                              <Trash2 size={15} aria-hidden="true" />
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
            <div className="tab-panel" hidden={tab !== 'History'}>
              {runs.length === 0 ? (
                <EmptyState
                  title="No saved analyses yet"
                  description="Reports from previous uploads on this server are listed here."
                />
              ) : (
                <div className="data-table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Analysed (UTC)</th>
                        <th>File</th>
                        <th>Alerts</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {runs.map(r => (
                        <tr key={r.id}>
                          <td className="mono">{when(r.timestamp)}</td>
                          <td className="mono">{r.file || r.id}</td>
                          <td className="mono">{r.alert_count}</td>
                          <td style={{ textAlign: 'right' }}>
                            <button type="button" className="btn" onClick={() => loadRun(r.id)}>
                              Open
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </>
        )}
      </main>

      {dragging && <div className="drop-overlay">Release to analyse</div>}

      <dialog
        ref={settingsDialog}
        onClose={e => {
          const input = e.currentTarget.querySelector('input')!
          try {
            if (e.currentTarget.returnValue === 'save') localStorage.setItem(KEY, input.value.trim())
          } catch {
            /* private mode */
          }
        }}
      >
        <form method="dialog">
          <h2>Settings</h2>
          <label>
            Server API key
            <input
              className="input"
              type="password"
              defaultValue={readKey()}
              placeholder="Only if your server sets API_KEY"
            />
          </label>
          <p className="t-13 muted" style={{ marginTop: 8 }}>
            Saved locally in this browser and sent in the X-API-Key header.
          </p>
          <div className="dialog-actions">
            <button type="submit" className="btn" value="cancel">
              Cancel
            </button>
            <button type="submit" className="btn primary" value="save">
              Save
            </button>
          </div>
        </form>
      </dialog>
    </div>
  )
}
