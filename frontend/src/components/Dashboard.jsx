import React, { useState, useEffect, useCallback, useMemo, useRef } from 'react'
import { useNavigate, useLocation, Navigate } from 'react-router-dom'
import AppShell from './AppShell'
import AuthForm from './AuthForm'
import TwoFactorPrompt from './TwoFactorPrompt'
import ScanBar from './console/ScanBar'
import VerdictPanel from './console/VerdictPanel'
import FeedLookup from './console/FeedLookup'
import { API_BASE } from '../lib/api'
import { requestJson, pollFileScan, timeoutMessage, POLL_MAX_ATTEMPTS } from '../lib/scanRequest'
import { BarChartIcon, FileIcon, GlobeIcon, CheckCircleIcon, ExclamationIcon, LockIcon } from './Icons'
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer, PieChart, Pie, Cell } from 'recharts'

/** The message plus the server's hint, so "not configured" also says which key. */
const errorText = (data, status) => {
  const parts = [data && data.error, data && data.details].filter(Boolean)
  return parts.length ? parts.join(' ') : `Scan failed (${status}).`
}

const STATUS_PILL = (status) => {
  const s = String(status || '').toLowerCase()
  if (s === 'malicious' || s === 'blocked') return 'pill pill-malicious'
  if (s === 'suspicious') return 'pill pill-suspicious'
  if (s === 'clean' || s === 'safe') return 'pill pill-safe'
  return 'pill pill-unknown'
}

const StatTile = ({ label, value, icon: Icon, tone = 'text-ink-200' }) => (
  <article className="stat-tile">
    <div className="flex items-center justify-between">
      <p className="label-mono">{label}</p>
      <Icon className={`w-3.5 h-3.5 ${tone}`} aria-hidden="true" />
    </div>
    <p className={`num text-[22px] leading-none font-semibold ${tone}`}>{value}</p>
  </article>
)

/** The session is read synchronously, before the first render, so a guard can
 *  never see "no token" for one frame and bounce a signed-in user to /login. */
const readSession = () => {
  try {
    return {
      token: localStorage.getItem('hawkeye_token'),
      user: localStorage.getItem('hawkeye_user'),
    }
  } catch (e) {
    return { token: null, user: null }
  }
}

export default function Dashboard() {
  const initialSession = readSession()
  const [token, setToken] = useState(initialSession.token)
  const [user, setUser] = useState(initialSession.user)
  const [message, setMessage] = useState(null)
  const [stats, setStats] = useState({
    filesScanned: 0,
    urlsScanned: 0,
    passwordsChecked: 0,
    threatsDetected: 0,
    cleanScans: 0,
    unknownScans: 0,
    totalScans: 0,
  })
  const [chartData, setChartData] = useState([
    { day: 'Mon', files: 0, urls: 0, passwords: 0 },
    { day: 'Tue', files: 0, urls: 0, passwords: 0 },
    { day: 'Wed', files: 0, urls: 0, passwords: 0 },
    { day: 'Thu', files: 0, urls: 0, passwords: 0 },
    { day: 'Fri', files: 0, urls: 0, passwords: 0 },
    { day: 'Sat', files: 0, urls: 0, passwords: 0 },
    { day: 'Sun', files: 0, urls: 0, passwords: 0 },
  ])
  const [history, setHistory] = useState([])
  const [backendOnline, setBackendOnline] = useState(null)

  // Console state: the scan bar plus the verdict it produced.
  const [scanType, setScanType] = useState('url')

  // Switching tab starts a new scan, so it must not carry the previous target
  // with it - a password left in the field would otherwise be checked as a URL
  // on the next tab.
  const selectScanType = (type) => {
    setScanType(type)
    setScanValue('')
    setScanFile(null)
    setScanError(null)
  }
  const [scanValue, setScanValue] = useState('')
  const [scanFile, setScanFile] = useState(null)
  const [scanning, setScanning] = useState(false)
  const [scanError, setScanError] = useState(null)
  const [scan, setScan] = useState(null)
  const [scanPending, setScanPending] = useState(null)
  // { stage: 'uploading' | 'analysing' | 'waiting', attempt, elapsedSeconds }
  const [scanStage, setScanStage] = useState(null)
  const scanRunRef = useRef(0)
  // The 2FA offer: shown once, only to accounts that have it off and have not
  // already said "not now". The server decides, this only asks.
  const [showTwoFactorPrompt, setShowTwoFactorPrompt] = useState(false)
  const [filter, setFilter] = useState('')

  const navigate = useNavigate()
  const location = useLocation()

  const showMessage = useCallback((msg, type) => {
    setMessage({ text: msg, type })
    setTimeout(() => setMessage(null), 5000)
  }, [])

  // Fetch stats (unchanged endpoint and shape; also reports backend reachability)
  const fetchStats = useCallback(async (authToken) => {
    if (!authToken) return
    try {
      const response = await fetch(`${API_BASE}/auth/stats`, {
        headers: {
          Authorization: `Bearer ${authToken}`,
        },
      })
      if (response.ok) {
        const data = await response.json()
        setStats({
          filesScanned: data.filesScanned,
          urlsScanned: data.urlsScanned,
          passwordsChecked: data.passwordsChecked,
          threatsDetected: data.threatsDetected,
          cleanScans: data.cleanScans,
          // Scans the scanners could not answer. Older responses do not send it.
          unknownScans: data.unknownScans || 0,
          totalScans: data.totalScans,
        })
        setChartData(data.chartData)
        setHistory(data.history)
        setBackendOnline(true)
      } else {
        setBackendOnline(false)
      }
    } catch (err) {
      console.error('Error fetching stats:', err)
      setBackendOnline(false)
    }
  }, [])

  useEffect(() => {
    if (!token) return
    fetchStats(token)
    // Refresh stats every 10 seconds for real-time updates
    const interval = setInterval(() => fetchStats(token), 10000)
    return () => clearInterval(interval)
  }, [token, fetchStats])

  // Jump to a section when the rail links to one.
  useEffect(() => {
    if (!location.hash) return
    const el = document.getElementById(location.hash.slice(1))
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' })
  }, [location.hash])

  const handleLogout = () => {
    localStorage.removeItem('hawkeye_token')
    localStorage.removeItem('hawkeye_user')
    setToken(null)
    setUser(null)
    showMessage('Logged out successfully', 'success')
    // Straight back to the landing: one way in, one way out.
    navigate('/', { replace: true })
  }

  /**
   * Runs the scan for the selected target type against the same endpoints
   * the dedicated scanner pages call. Nothing about the request or the
   * response shape changes here; only the presentation.
   */
  const runScan = async () => {
    if (scanType === 'feeds') return
    if (!token) {
      showMessage('Sign in to run a scan', 'error')
      return
    }
    // A new scan cancels the poll loop of the previous one, so two scans never
    // race for the same panel.
    const runId = ++scanRunRef.current
    const stillCurrent = () => scanRunRef.current === runId

    setScanError(null)
    setScanPending(null)
    setScanStage(null)
    setScanning(true)
    const startedAt = performance.now()
    const target = scanType === 'file' ? scanFile?.name : scanValue

    try {
      if (scanType === 'file') {
        if (!scanFile) {
          setScanError('Choose a file first.')
          return
        }
        const formData = new FormData()
        formData.append('file', scanFile)
        setScanStage({ stage: 'uploading', attempt: 0, elapsedSeconds: 0 })
        const post = await requestJson('/scan/file', { token, form: formData, timeoutMs: 60000 })
        if (!stillCurrent()) return

        if (post.timedOut || post.networkError) {
          setScanError(post.timedOut ? timeoutMessage('file') : `Could not reach the server: ${post.networkError}`)
          showMessage('Scan failed', 'error')
          return
        }

        // 202: VirusTotal has the file and is analysing it. Follow it here, with
        // a stage and a check count, instead of holding the screen on "scanning".
        if (post.status === 202 && post.data?.id) {
          // The upload is done; VirusTotal has it. Show the analysis stage from
          // here, before the first check comes back.
          setScanStage({ stage: 'analysing', attempt: 0, elapsedSeconds: 0, maxAttempts: POLL_MAX_ATTEMPTS })
          const outcome = await pollFileScan(post.data.id, {
            token,
            shouldContinue: stillCurrent,
            onStage: (stage) => {
              if (stillCurrent()) setScanStage(stage)
            },
          })
          if (!stillCurrent()) return

          if (outcome.kind === 'complete') {
            setScan({
              type: 'file',
              target,
              result: outcome.data,
              at: new Date(),
              durationMs: Math.round(performance.now() - startedAt),
            })
            showMessage('Scan complete', 'success')
            fetchStats(token)
            return
          }
          if (outcome.kind === 'timeout') {
            setScanPending({ type: 'file', target, message: outcome.message, at: new Date() })
            showMessage('Still analysing at VirusTotal', 'info')
            fetchStats(token)
            return
          }
          setScanError(errorText(outcome.data, outcome.status))
          showMessage('Scan failed', 'error')
          return
        }

        if (post.ok) {
          setScan({
            type: 'file',
            target,
            result: post.data,
            at: new Date(),
            durationMs: Math.round(performance.now() - startedAt),
          })
          showMessage(post.data?.cached ? 'Scan complete (already on record)' : 'Scan complete', 'success')
          fetchStats(token)
          return
        }
        setScanError(errorText(post.data, post.status))
        showMessage((post.data && post.data.error) || 'Scan failed', 'error')
        return
      }

      const timeoutMs = { url: 45000, password: 20000 }[scanType] || 30000
      const request =
        scanType === 'url'
          ? requestJson('/url/scan', { token, json: { url: scanValue }, timeoutMs })
          : requestJson('/password/check', { token, json: { password: scanValue }, timeoutMs })

      const { ok, status, data, timedOut, networkError } = await request
      if (!stillCurrent()) return
      const durationMs = Math.round(performance.now() - startedAt)

      if (timedOut) {
        setScanError(timeoutMessage(scanType))
        showMessage('Scan timed out', 'error')
        return
      }
      if (networkError) {
        setScanError(`Could not reach the server: ${networkError}`)
        showMessage('Scan failed', 'error')
        return
      }
      if (ok) {
        setScan({ type: scanType, target, result: data, at: new Date(), durationMs })
        showMessage('Scan complete', 'success')
        fetchStats(token)
        return
      }
      setScanError(errorText(data, status))
      showMessage((data && data.error) || 'Scan failed', 'error')
    } finally {
      if (stillCurrent()) setScanning(false)
    }
  }

  useEffect(() => {
    if (!token) return undefined
    let cancelled = false
    ;(async () => {
      try {
        const res = await fetch(`${API_BASE}/2fa/status`, { headers: { Authorization: `Bearer ${token}` } })
        const data = await res.json()
        if (!cancelled && res.ok && data.shouldPrompt) setShowTwoFactorPrompt(true)
      } catch (e) {
        // No prompt is the safe failure: it is an offer, not a requirement.
      }
    })()
    return () => { cancelled = true }
  }, [token])

  const dismissTwoFactorPrompt = async () => {
    setShowTwoFactorPrompt(false)
    try {
      await fetch(`${API_BASE}/2fa/dismiss-prompt`, { method: 'POST', headers: { Authorization: `Bearer ${token}` } })
    } catch (e) {
      // If it did not save, the worst case is being asked again next time.
    }
  }

  const filteredHistory = useMemo(() => {
    const q = filter.trim().toLowerCase()
    if (!q) return history
    return history.filter((h) =>
      [h.name, h.type, h.status, String(h.threats)].some((v) => String(v || '').toLowerCase().includes(q)),
    )
  }, [history, filter])

  const pieData = [
    { name: 'Clean', value: stats.cleanScans },
    { name: 'Threats', value: stats.threatsDetected },
    // Scans the scanners could not answer. Shown only when there are any, so
    // the pie still adds up to the total instead of quietly losing them.
    ...(stats.unknownScans > 0 ? [{ name: 'Not checked', value: stats.unknownScans }] : []),
  ]

  // One way in: signed out, the console sends you to the login screen rather
  // than opening a modal on top of itself.
  if (!token) return <Navigate to="/login" replace />

  return (
    <AppShell
      user={user}
      token={token}
      crumb="console / overview"
      onLogout={handleLogout}
      backendOnline={backendOnline}
      historyCount={stats.totalScans}
      searchValue={filter}
      onSearch={setFilter}
    >
      {message && (
        <div
          role="alert"
          aria-live="polite"
          aria-atomic="true"
          className={`fixed bottom-4 right-4 z-50 px-4 py-2 rounded-md border font-mono text-[11.5px] ${
            message.type === 'success'
              ? 'bg-accent-500/10 text-accent-300 border-accent-600/40'
              : message.type === 'info'
              ? 'bg-ink-800 text-ink-200 border-line-strong'
              : 'bg-red-500/10 text-red-200 border-red-500/40'
          }`}
        >
          {message.text}
        </div>
      )}

      <div className="space-y-4" id="console" style={{ scrollMarginTop: '4rem' }}>
        <ScanBar
          type={scanType}
          onTypeChange={selectScanType}
          value={scanValue}
          onValueChange={setScanValue}
          file={scanFile}
          onFileChange={setScanFile}
          onScan={runScan}
          scanning={scanning}
          stage={scanStage}
          error={scanError}
        />

        {/* Verdict + recent activity */}
        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_320px] gap-4">
          {scanType === 'feeds' ? (
            <FeedLookup token={token} onLookupDone={() => fetchStats(token)} />
          ) : (
          <VerdictPanel
            scan={scan}
            scanning={scanning}
            stage={scanStage}
            pending={scanPending}
            error={scanError}
            scanType={scanType}
            onRetry={runScan}
          />
          )}

          <section className="panel flex flex-col" aria-label="Recent scan activity">
            <div className="panel-head">
              <h2 className="panel-title">Recent activity</h2>
              <span className="panel-meta flex items-center gap-1.5">
                <span className="dot bg-accent-500" />
                polling 10s
              </span>
            </div>
            <div className="flex-1 overflow-y-auto max-h-[400px] divide-y divide-line-soft">
              {history.length === 0 ? (
                <p className="p-4 text-[12px] text-ink-400">No scans recorded yet.</p>
              ) : (
                history.map((h) => (
                  <div key={h.id} className="px-3 py-[7px] flex items-center gap-2">
                    <span className="font-mono text-[10.5px] text-ink-400 w-[62px] shrink-0">{h.time}</span>
                    <span className={STATUS_PILL(h.status)}>{h.status}</span>
                    <span className="font-mono text-[11px] text-ink-300 truncate">{h.name}</span>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>

        {/* Totals */}
        <section aria-label="Security statistics overview" className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-3">
          <StatTile label="Total scans" value={stats.totalScans} icon={BarChartIcon} tone="text-ink-100" />
          <StatTile label="Files" value={stats.filesScanned} icon={FileIcon} tone="text-ink-200" />
          <StatTile label="URLs" value={stats.urlsScanned} icon={GlobeIcon} tone="text-ink-200" />
          <StatTile label="Clean" value={stats.cleanScans} icon={CheckCircleIcon} tone="text-accent-400" />
          <StatTile label="Threats" value={stats.threatsDetected} icon={ExclamationIcon} tone="text-red-300" />
        </section>

        {/* Charts */}
        <section aria-label="Scanning statistics charts" className="grid lg:grid-cols-2 gap-4">
          <article className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Weekly activity</h2>
              <span className="panel-meta">last 7 days</span>
            </div>
            <div className="p-3" role="img" aria-label="Line chart of files, URLs and passwords scanned per day">
              <ResponsiveContainer width="100%" height={220}>
                <LineChart data={chartData} margin={{ top: 4, right: 8, left: -18, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="2 4" stroke="#1b2129" vertical={false} />
                  <XAxis dataKey="day" stroke="#5d6875" tick={{ fontSize: 10, fontFamily: 'monospace' }} tickLine={false} axisLine={{ stroke: '#1b2129' }} />
                  <YAxis stroke="#5d6875" tick={{ fontSize: 10, fontFamily: 'monospace' }} tickLine={false} axisLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0e1116', border: '1px solid #28303b', borderRadius: 6, fontSize: 11, fontFamily: 'monospace' }}
                    labelStyle={{ color: '#8b95a3' }}
                  />
                  <Legend wrapperStyle={{ fontSize: 10, fontFamily: 'monospace', textTransform: 'uppercase', letterSpacing: '0.08em', color: '#8b95a3' }} />
                  <Line type="monotone" dataKey="files" stroke="#3ddc84" strokeWidth={1.6} dot={false} name="files" />
                  <Line type="monotone" dataKey="urls" stroke="#8b95a3" strokeWidth={1.6} dot={false} name="urls" />
                  <Line type="monotone" dataKey="passwords" stroke="#5d6875" strokeWidth={1.6} dot={false} name="passwords" />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </article>

          <article className="panel">
            <div className="panel-head">
              <h2 className="panel-title">Scan results</h2>
              <span className="panel-meta">{stats.totalScans} total</span>
            </div>
            <div className="p-3" role="img" aria-label={`Pie chart: ${stats.cleanScans} clean scans, ${stats.threatsDetected} threats and ${stats.unknownScans} not checked`}>
              <ResponsiveContainer width="100%" height={220}>
                <PieChart>
                  <Pie
                    data={pieData}
                    cx="50%"
                    cy="50%"
                    labelLine={false}
                    label={({ name, value }) => (value > 0 ? `${name}: ${value}` : '')}
                    outerRadius={78}
                    innerRadius={44}
                    dataKey="value"
                    stroke="#0a0c0f"
                    strokeWidth={2}
                  >
                    <Cell fill="#3ddc84" />
                    <Cell fill="#ff6b6b" />
                    <Cell fill="#5d6875" />
                  </Pie>
                  <Tooltip contentStyle={{ backgroundColor: '#0e1116', border: '1px solid #28303b', borderRadius: 6, fontSize: 11, fontFamily: 'monospace' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </article>
        </section>

        {/* Scan history */}
        <section id="scan-history" className="panel scroll-mt-16" aria-label="Scan history table">
          <div className="panel-head">
            <h2 className="panel-title">Scan history</h2>
            <span className="panel-meta">
              {filter ? `${filteredHistory.length} matching` : `${stats.totalScans} total · ${stats.threatsDetected} threats`}
            </span>
          </div>
          {filteredHistory.length > 0 ? (
            <div className="overflow-x-auto">
              <table className="table-console" role="table">
                <caption className="sr-only">
                  Scan history showing type, target, verdict, threats detected and when the scan ran
                </caption>
                <thead>
                  <tr>
                    <th className="w-[92px]">Type</th>
                    <th>Target</th>
                    <th className="w-[130px]">Verdict</th>
                    <th className="w-[90px]">Threats</th>
                    <th className="w-[110px]">When</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHistory.map((row) => (
                    <tr key={row.id}>
                      <td>
                        <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-ink-400">{row.type}</span>
                      </td>
                      <td className="font-mono text-[12px] text-ink-100 truncate max-w-[520px]">{row.name}</td>
                      <td>
                        <span className={STATUS_PILL(row.status)} aria-label={`Verdict: ${row.status}`}>
                          {row.status}
                        </span>
                      </td>
                      <td>
                        <span className={`num text-[12px] font-semibold ${row.threats > 0 ? 'text-red-300' : 'text-accent-400'}`}>
                          {row.threats}
                        </span>
                      </td>
                      <td className="font-mono text-[11px] text-ink-400">{row.time}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-10 text-center">
              <p className="text-[13px] text-ink-200 mb-1">{filter ? 'No scans match that filter' : 'No scans yet'}</p>
              <p className="text-[11.5px] text-ink-400">
                {filter ? 'Clear the filter in the top bar.' : 'Run a scan above and it lands here.'}
              </p>
            </div>
          )}
        </section>

        {/* Account security */}
        {/* Tools - each one is a console tab, not a page of its own. */}
        <section aria-label="Available security tools" className="grid md:grid-cols-3 gap-3">
          {[
            { label: 'URL Scanner', desc: 'Analyse URLs for phishing and malware', type: 'url', icon: GlobeIcon },
            { label: 'File Scanner', desc: 'Files, engines and the local heuristic analysis', type: 'file', icon: FileIcon },
            { label: 'Breach Check', desc: 'Check a password against known breaches, with no key needed', type: 'password', icon: LockIcon },
          ].map((tool) => (
            <button
              key={tool.label}
              type="button"
              onClick={() => {
                selectScanType(tool.type)
                document.getElementById('console')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
              }}
              className="panel p-4 text-left hover:border-line-strong hover:bg-ink-850 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-500/40"
              aria-label={`${tool.label} - ${tool.desc}. Opens the ${tool.type} tab above.`}
            >
              <div className="flex items-center gap-2 mb-2">
                <tool.icon className="w-4 h-4 text-accent-500" aria-hidden="true" />
                <h3 className="text-[13px] font-semibold text-ink-100">{tool.label}</h3>
              </div>
              <p className="text-[11.5px] text-ink-400 mb-3">{tool.desc}</p>
              <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-accent-500">open tab →</span>
            </button>
          ))}
        </section>
      </div>

      <TwoFactorPrompt
        isOpen={showTwoFactorPrompt}
        token={token}
        onClose={() => setShowTwoFactorPrompt(false)}
        onDismiss={dismissTwoFactorPrompt}
      />
    </AppShell>
  )
}
