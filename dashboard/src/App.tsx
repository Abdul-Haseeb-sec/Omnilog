import { useCallback, useEffect, useRef, useState } from 'react'
import {
  Bookmark,
  Download,
  FileJson,
  FileSpreadsheet,
  History,
  LayoutDashboard,
  ListChecks,
  Moon,
  Network,
  Settings,
  ShieldAlert,
  Sun,
  Trash2,
  Upload,
} from 'lucide-react'
import type { Alert, AlertFilter, Report, Run, Severity, UploadProgress, Verdict } from './lib'
import {
  KEY,
  DEFAULT_UPLOAD_MB,
  NO_FILTER,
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
import { PageHead } from './components/PageHead'
import { StartScreen } from './components/StartScreen'

const REPORT_TABS = [
  ['Overview', LayoutDashboard],
  ['Alerts', ShieldAlert],
  ['Sources', Network],
  ['Detections', ListChecks],
] as const
const SAVED_TABS = [
  ['History', History, 'History'],
  ['Intel', Bookmark, 'Addresses'],
] as const
type Tab = (typeof REPORT_TABS)[number][0] | (typeof SAVED_TABS)[number][0]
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

function BrandMark() {
  return (
    <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true">
      <path d="M3 5h18M3 12h7M15 12h6M3 19h12" stroke="currentColor" strokeWidth="2" fill="none" />
      <path d="M12.5 8.5v7M18 15.5v7" stroke="var(--mark)" strokeWidth="2.5" fill="none" />
    </svg>
  )
}

export default function App() {
  const [report, setReport] = useState<Report | null>(null)
  const [tab, setTab] = useState<Tab>('Overview')
  const [selected, setSelected] = useState<Alert | null>(null)
  const [filter, setFilter] = useState<AlertFilter>(NO_FILTER)
  const [busyFile, setBusyFile] = useState('')
  const [progress, setProgress] = useState<UploadProgress>({ phase: 'uploading', loaded: 0, total: 1 })
  const [message, setMessage] = useState<{ text: string; bad?: boolean } | null>(null)
  const [startError, setStartError] = useState<string | null>(null)
  const [intel, setIntel] = useState<Intel>({})
  const [runs, setRuns] = useState<Run[]>([])
  const [maxMb, setMaxMb] = useState(DEFAULT_UPLOAD_MB)
  const [dragging, setDragging] = useState(false)
  const [exportOpen, setExportOpen] = useState(false)
  const [theme, setTheme] = useState(
    () => savedTheme() || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'),
  )

  const upload = useRef<AbortController | null>(null)
  const exportButton = useRef<HTMLButtonElement>(null)
  const fileInput = useRef<HTMLInputElement>(null)
  const settingsDialog = useRef<HTMLDialogElement>(null)
  const exportWrap = useRef<HTMLDivElement>(null)
  const scrollByTab = useRef<Partial<Record<Tab, number>>>({})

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
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      setExportOpen(false)
      exportButton.current?.focus()
    }
    window.addEventListener('mousedown', onDown)
    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('mousedown', onDown)
      window.removeEventListener('keydown', onKey)
    }
  }, [exportOpen])

  const fail = useCallback((e: unknown, onStart = false) => {
    const text = e instanceof Error ? e.message : String(e)
    if (onStart) setStartError(text)
    else setMessage({ text, bad: true })
  }, [])

  // Past reports are listed on the first screen, so a page reload never hides them
  useEffect(() => {
    api<Run[]>('/reports').then(setRuns).catch(e => fail(e, true))
    // The default stays if this fails; the server enforces its limit either way
    api<{ max_upload_mb?: number }>('/health').then(h => h.max_upload_mb && setMaxMb(h.max_upload_mb)).catch(() => {})
  }, [fail])

  const show = useCallback((r: Report) => {
    setReport(order(r))
    setSelected(null)
    setFilter(NO_FILTER)
    scrollByTab.current = {}
    setTab('Overview')
    window.scrollTo(0, 0)
  }, [])

  const analyse = useCallback(
    async (f: File) => {
      setMessage(null)
      setStartError(null)
      if (f.size > maxMb * 1024 * 1024) {
        const msg = `${f.name} is ${formatBytes(f.size)}. The maximum upload size is ${maxMb} MB.`
        if (report) setMessage({ text: msg, bad: true })
        else setStartError(msg)
        return
      }
      setBusyFile(f.name)
      setProgress({ phase: 'uploading', loaded: 0, total: f.size || 1 })
      try {
        upload.current = new AbortController()
        show(await uploadReport(f, setProgress, upload.current.signal))
      } catch (e) {
        if (!(e instanceof DOMException && e.name === 'AbortError')) fail(e, !report)
      } finally {
        setBusyFile('')
      }
    },
    [fail, report, show, maxMb],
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
    (a: Alert, query = '') => {
      scrollByTab.current[tab] = window.scrollY
      setFilter({ ...NO_FILTER, query })
      // Several alerts match: show the list rather than jumping into the first one
      setSelected(query && window.matchMedia('(max-width: 900px)').matches ? null : a)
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
          a.tag_ip === ip ? { ...a, classification, classification_source: 'Manual Tag' } : a,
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

  const deleteRun = async (r: Run) => {
    if (!window.confirm(`Delete the report for ${r.file || r.id}? This cannot be undone.`)) return
    try {
      await api(`/reports/${r.id}`, { method: 'DELETE' })
      setRuns(list => list.filter(x => x.id !== r.id))
    } catch (e) {
      fail(e)
    }
  }

  const loadRun = (id: string) => {
    api<Report>(`/reports/${id}`)
      .then(show)
      .catch(e => fail(e, !report && tab === 'Overview'))
  }

  const onSaved = tab === 'History' || tab === 'Intel'
  const cov = report?.coverage

  const navButton = (t: Tab, Icon: typeof Upload, label: string = t) => (
    <li key={t}>
      <button type="button" className="nav-btn" aria-current={tab === t ? 'page' : undefined} onClick={() => go(t)}>
        <Icon size={18} strokeWidth={1.75} aria-hidden="true" />
        <span className="nav-label">{label}</span>
        {t === 'Alerts' && report && <span className="nav-count">{report.alerts.length.toLocaleString()}</span>}
      </button>
    </li>
  )

  return (
    <div
      className="app"
      onDragOver={e => {
        e.preventDefault()
        if (report || onSaved) setDragging(true)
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
      <a className="skip-link" href="#content">
        Skip to content
      </a>
      <nav className="sidebar" aria-label="Sections">
        <span className="brand">
          <BrandMark />
          <span className="brand-name">OmniLog</span>
        </span>
        <h2 className="nav-group" id="nav-report">{report ? 'This report' : 'Start'}</h2>
        <ul aria-labelledby="nav-report">
          {report ? REPORT_TABS.map(([t, Icon]) => navButton(t, Icon)) : navButton('Overview', Upload, 'Analyse')}
        </ul>
        <h2 className="nav-group" id="nav-saved">Saved</h2>
        <ul aria-labelledby="nav-saved">{SAVED_TABS.map(([t, Icon, label]) => navButton(t, Icon, label))}</ul>
      </nav>

      <header className="topbar">
        <BrandMark />
        <div className="case">
          {report ? (
            <>
              <span className="case-file mono" title={cov?.file}>{cov?.file ?? 'Saved report'}</span>
              <span className="case-meta">
                {cov?.format && <span>{cov.format}</span>}
                <span>Analysed {when(report.timestamp).slice(0, 16)} UTC</span>
              </span>
            </>
          ) : (
            <span className="case-meta">No file open</span>
          )}
        </div>
        <div className="tools">
          {report && (
            <div ref={exportWrap} className="menu-wrap">
              <button
                ref={exportButton}
                type="button"
                className="btn"
                aria-label="Export"
                aria-expanded={exportOpen}
                onClick={() => setExportOpen(o => !o)}
              >
                <Download size={15} aria-hidden="true" />
                <span className="btn-label">Export</span>
              </button>
              {exportOpen && (
                <div className="menu-pop">
                  <button
                    type="button"
                    onClick={() => {
                      download('omnilog-alerts.csv', 'text/csv', toCsv(report.alerts))
                      setExportOpen(false)
                    }}
                  >
                    <FileSpreadsheet size={15} aria-hidden="true" />
                    Alerts as CSV
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      download('omnilog-report.json', 'application/json', JSON.stringify(report, null, 2))
                      setExportOpen(false)
                    }}
                  >
                    <FileJson size={15} aria-hidden="true" />
                    Full report as JSON
                  </button>
                </div>
              )}
            </div>
          )}
          {(report || onSaved) && (
            <button
              type="button"
              className="btn primary"
              aria-label="Analyse file"
              disabled={!!busyFile}
              onClick={() => fileInput.current?.click()}
            >
              <Upload size={15} aria-hidden="true" />
              <span className="btn-label">Analyse file</span>
            </button>
          )}
          <button
            type="button"
            className="icon-btn"
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          >
            {theme === 'dark' ? <Sun size={17} aria-hidden="true" /> : <Moon size={17} aria-hidden="true" />}
          </button>
          <button type="button" className="icon-btn" aria-label="Settings" onClick={() => settingsDialog.current?.showModal()}>
            <Settings size={17} aria-hidden="true" />
          </button>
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
          <button type="button" className="btn ghost" onClick={() => setMessage(null)}>
            Dismiss
          </button>
        </div>
      )}

      <main id="content" tabIndex={-1}>
        {busyFile ? (
          <AnalysingScreen fileName={busyFile} progress={progress} onCancel={() => upload.current?.abort()} />
        ) : !report && !onSaved ? (
          <StartScreen
            onChoose={() => fileInput.current?.click()}
            onDropFile={analyse}
            onSample={() => analyse(sampleFile())}
            error={startError}
            onDismissError={() => setStartError(null)}
            disabled={!!busyFile}
            recent={runs}
            maxMb={maxMb}
            onOpenRun={loadRun}
          />
        ) : (
          <>
            {report && (
              <>
                <div className="tab-panel" hidden={tab !== 'Overview'}>
                  <Overview report={report} open={openAlert} />
                </div>
                <div className="tab-panel" hidden={tab !== 'Alerts'}>
                  <Alerts alerts={report.alerts} selected={selected} select={setSelected} tag={tag} filter={filter} setFilter={setFilter} />
                </div>
                <div className="tab-panel" hidden={tab !== 'Sources'}>
                  <Sources alerts={report.alerts} open={openAlert} />
                </div>
                <div className="tab-panel" hidden={tab !== 'Detections'}>
                  <Detections checks={report.checks ?? []} alerts={report.alerts} />
                </div>
              </>
            )}
            <div className="tab-panel" hidden={tab !== 'Intel'}>
              <PageHead title="Saved addresses" note="Addresses you marked. Every new analysis uses these verdicts." />
              {Object.keys(intel).length === 0 ? (
                <EmptyState
                  title="No saved addresses"
                  description="Open an alert and mark its address malicious or safe. It will be listed here."
                />
              ) : (
                <div className="data-table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Address</th>
                        <th>Verdict</th>
                        <th>Source</th>
                        <th><span className="sr-only">Action</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(intel).map(([ip, v]) => (
                        <tr key={ip}>
                          <td data-label="Address" className="mono">{ip}</td>
                          <td data-label="Verdict">{VERDICT_LABEL[v.classification]}</td>
                          <td data-label="Source" className="muted">{v.source || 'Manual Tag'}</td>
                          <td className="cell-action">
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
              <PageHead title="History" note="Every report saved on this server, newest first." />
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
                        <th><span className="sr-only">Action</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {runs.map(r => (
                        <tr key={r.id}>
                          <td data-label="Analysed (UTC)" className="mono">{when(r.timestamp)}</td>
                          <td data-label="File" className="mono">{r.file || r.id}</td>
                          <td data-label="Alerts" className="mono">{r.alert_count}</td>
                          <td className="cell-action">
                            <button type="button" className="btn" onClick={() => loadRun(r.id)}>
                              Open
                            </button>
                            <button
                              type="button"
                              className="icon-btn"
                              aria-label={`Delete report for ${r.file || r.id}`}
                              onClick={() => deleteRun(r)}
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
              autoComplete="off"
              defaultValue={readKey()}
              placeholder="Only if your server sets API_KEY"
            />
          </label>
          <p className="t-13 muted">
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
