import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router-dom'
import AppShell from '../components/AppShell'
import ScanBar from '../components/console/ScanBar'
import VerdictPanel from '../components/console/VerdictPanel'
import FeedLookup from '../components/console/FeedLookup'
import RecentScans from '../components/console/RecentScans'
import { API_BASE, clearSession, endSession, getSessionUser, hasSession, withSession } from '../lib/api'
import { requestJson, pollFileScan, timeoutMessage, POLL_MAX_ATTEMPTS } from '../lib/scanRequest'
import { fetchLatestScan, fetchScans } from '../lib/scans'
import { toPanelScan } from '../lib/restoredScan'

/** The message plus the server's hint, so "not configured" also says which key. */
const errorText = (data, status) => {
  const parts = [data && data.error, data && data.details].filter(Boolean)
  return parts.length ? parts.join(' ') : `Scan failed (${status}).`
}

const SCAN_TYPES = ['url', 'file', 'password', 'feeds']

/**
 * The console: pick a target type, run it, read the verdict.
 *
 * Nothing about the request or the response shape changes here; only the
 * presentation. A finished scan is also a report, so it links straight to the
 * full page instead of dying with the tab.
 */
export default function ScanConsole() {
  const [user] = useState(() => getSessionUser())
  const [params] = useSearchParams()
  const initialType = SCAN_TYPES.includes(params.get('type')) ? params.get('type') : 'url'

  const [message, setMessage] = useState(null)
  const [backendOnline, setBackendOnline] = useState(null)
  const [historyCount, setHistoryCount] = useState(null)
  const [recent, setRecent] = useState([])

  const [scanType, setScanType] = useState(initialType)
  const [scanValue, setScanValue] = useState('')
  const [scanFile, setScanFile] = useState(null)
  const [scanning, setScanning] = useState(false)
  const [scanError, setScanError] = useState(null)
  const [scan, setScan] = useState(null)
  const [scanPending, setScanPending] = useState(null)
  const [scanStage, setScanStage] = useState(null)
  const [latestLoading, setLatestLoading] = useState(() => hasSession())
  const scanRunRef = useRef(0)

  const navigate = useNavigate()
  const signedIn = hasSession()

  const showMessage = useCallback((msg, type) => {
    setMessage({ text: msg, type })
    setTimeout(() => setMessage(null), 5000)
  }, [])

  // Switching tab starts a new scan, so it must not carry the previous target
  // with it - a password left in the field would otherwise be checked as a URL
  // on the next tab. The result already on screen stays: the panel keeps
  // showing the last scan until another one runs, whichever tab is open.
  const selectScanType = (type) => {
    setScanType(type)
    setScanValue('')
    setScanFile(null)
    setScanError(null)
    setScanPending(null)
    setScanStage(null)
  }

  // The rail badge and the recent list both come from the API, so a finished
  // scan shows up in both without a page reload.
  const refreshCount = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/auth/stats`, withSession())
      if (!res.ok) {
        setBackendOnline(false)
        return
      }
      const data = await res.json()
      setHistoryCount(data.totalScans ?? null)
      setBackendOnline(true)
    } catch (e) {
      setBackendOnline(false)
    }
    try {
      const list = await fetchScans({ limit: 5 })
      setRecent(list.scans || [])
    } catch (e) {
      /* the list is a convenience; the scan itself is unaffected */
    }
  }, [])

  useEffect(() => {
    if (signedIn) refreshCount()
  }, [signedIn, refreshCount])

  // The console opens on the last scan, not an empty panel: the newest report on
  // this account is read from the server on mount and stays on screen until a
  // scan replaces it. Nothing is kept in the browser, so a scan run on another
  // device is the one that shows up here.
  useEffect(() => {
    if (!signedIn) {
      setLatestLoading(false)
      return undefined
    }
    let cancelled = false
    setLatestLoading(true)
    fetchLatestScan()
      .then((report) => {
        const restored = toPanelScan(report)
        // A scan started while this was in flight owns the panel.
        if (!cancelled && restored && scanRunRef.current === 0) setScan(restored)
      })
      .catch(() => {
        /* the panel falls back to its idle state; the scanner itself is fine */
      })
      .finally(() => {
        if (!cancelled) setLatestLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [signedIn])

  const handleLogout = () => {
    endSession()
    clearSession()
    navigate('/', { replace: true })
  }

  const runScan = async () => {
    if (scanType === 'feeds') return
    if (!signedIn) {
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
    setScan(null)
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
        const post = await requestJson('/scan/file', { form: formData, timeoutMs: 60000 })
        if (!stillCurrent()) return

        if (post.timedOut || post.networkError) {
          setScanError(post.timedOut ? timeoutMessage('file') : `Could not reach the server: ${post.networkError}`)
          showMessage('Scan failed', 'error')
          return
        }

        // 202: VirusTotal has the file and is analysing it. Follow it here, with
        // a stage and a check count, instead of holding the screen on "scanning".
        if (post.status === 202 && post.data?.id) {
          setScanStage({ stage: 'analysing', attempt: 0, elapsedSeconds: 0, maxAttempts: POLL_MAX_ATTEMPTS })
          const outcome = await pollFileScan(post.data.id, {
            shouldContinue: stillCurrent,
            onStage: (stage) => {
              if (stillCurrent()) setScanStage(stage)
            },
          })
          if (!stillCurrent()) return

          if (outcome.kind === 'complete') {
            setScan({
              id: post.data.id,
              type: 'file',
              target,
              result: outcome.data,
              at: new Date(),
              durationMs: Math.round(performance.now() - startedAt),
            })
            showMessage('Scan complete', 'success')
            refreshCount()
            return
          }
          if (outcome.kind === 'timeout') {
            setScanPending({ id: post.data.id, type: 'file', target, message: outcome.message, at: new Date() })
            showMessage('Still analysing at VirusTotal', 'info')
            refreshCount()
            return
          }
          setScanError(errorText(outcome.data, outcome.status))
          showMessage('Scan failed', 'error')
          return
        }

        if (post.ok) {
          setScan({
            id: post.data?.id,
            type: 'file',
            target,
            result: post.data,
            at: new Date(),
            durationMs: Math.round(performance.now() - startedAt),
          })
          showMessage(post.data?.cached ? 'Scan complete (already on record)' : 'Scan complete', 'success')
          refreshCount()
          return
        }
        setScanError(errorText(post.data, post.status))
        showMessage((post.data && post.data.error) || 'Scan failed', 'error')
        return
      }

      const timeoutMs = { url: 45000, password: 20000 }[scanType] || 30000
      const request =
        scanType === 'url'
          ? requestJson('/url/scan', { json: { url: scanValue }, timeoutMs })
          : requestJson('/password/check', { json: { password: scanValue }, timeoutMs })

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
        setScan({ id: data?.id, type: scanType, target, result: data, at: new Date(), durationMs })
        showMessage('Scan complete', 'success')
        refreshCount()
        return
      }
      setScanError(errorText(data, status))
      showMessage((data && data.error) || 'Scan failed', 'error')
    } finally {
      if (stillCurrent()) setScanning(false)
    }
  }

  if (!signedIn) return <Navigate to="/login" replace />

  return (
    <AppShell
      user={user}
      crumb="console / new scan"
      onLogout={handleLogout}
      backendOnline={backendOnline}
      historyCount={historyCount}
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
        <header className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-[17px] font-semibold text-white leading-tight">New scan</h1>
            <p className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-ink-500 mt-1">
              url · file · password · threat feeds
            </p>
          </div>
          <Link to="/scans" className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-ink-400 hover:text-ink-100">
            scan history →
          </Link>
        </header>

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

        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_300px] gap-4 items-start">
          <div className="space-y-2">
            {scanType === 'feeds' ? (
              <FeedLookup onLookupDone={() => refreshCount()} />
            ) : (
              <VerdictPanel
                scan={scan}
                loading={latestLoading}
                scanning={scanning}
                stage={scanStage}
                pending={scanPending}
                error={scanError}
                scanType={scanType}
                onRetry={runScan}
              />
            )}

            {scan?.id && (
              <Link
                to={`/scans/${scan.id}`}
                className="btn-ghost w-full px-3 py-2 font-mono text-[10.5px] tracking-[0.1em] justify-between"
              >
                <span>OPEN THE FULL REPORT · engines, timeline, raw JSON</span>
                <span aria-hidden="true">→</span>
              </Link>
            )}
          </div>

          <aside className="space-y-4">
            <section className="panel" aria-label="How the console scans">
            <div className="panel-head">
              <h2 className="panel-title">How this scans</h2>
            </div>
            <div className="px-4 py-3 space-y-3">
              <div>
                <p className="label-mono mb-1">URL</p>
                <p className="text-[11.5px] text-ink-400 leading-relaxed">
                  Safe Browsing first, then VirusTotal, then the local heuristics. The redirect chain is followed hop by hop and
                  refused if it lands on a private address.
                </p>
              </div>
              <div>
                <p className="label-mono mb-1">File</p>
                <p className="text-[11.5px] text-ink-400 leading-relaxed">
                  The local engines answer immediately (heuristics, YARA, ClamAV, document parsing) while VirusTotal analyses the
                  bytes. A file it has never seen takes 30 seconds to a few minutes.
                </p>
              </div>
              <div>
                <p className="label-mono mb-1">Password</p>
                <p className="text-[11.5px] text-ink-400 leading-relaxed">
                  Sent to Pwned Passwords as the first five characters of a SHA-1 hash. The password itself never leaves this
                  server.
                </p>
              </div>
              <div className="pt-2 border-t border-line">
                <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500 leading-relaxed">
                  every scan is saved to your history with its verdict and the engines that answered
                </p>
              </div>
            </div>
            </section>

            <RecentScans rows={recent} title="Recent scans" limit={5} />
          </aside>
        </div>
      </div>
    </AppShell>
  )
}
