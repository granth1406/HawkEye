import React, { useCallback, useEffect, useState } from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import AppShell from '../components/AppShell'
import TwoFactorPrompt from '../components/TwoFactorPrompt'
import StatTiles from '../components/console/StatTiles'
import ActivityChart from '../components/console/ActivityChart'
import ScanTable from '../components/console/ScanTable'
import RecentScans from '../components/console/RecentScans'
import { API_BASE, getSessionUser, hasSession, withSession } from '../lib/api'
import { formatStamp, relativeTime } from '../lib/scans'

/* The landing page: what has happened, at a glance, before anything is asked of
   the user. Scanning is one click away and never in the way. */

const TOOLS = [
  { type: 'url', label: 'URL scanner', desc: 'Safe Browsing, VirusTotal and the local analysis on one link.', icon: 'M10 13a5 5 0 007 0l2-2a5 5 0 00-7-7l-1 1M14 11a5 5 0 00-7 0l-2 2a5 5 0 007 7l1-1' },
  { type: 'file', label: 'File scanner', desc: 'Engines, YARA, ClamAV and what a document actually does.', icon: 'M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5zM14 3v5h5' },
  { type: 'password', label: 'Breach check', desc: 'A password against known breaches, with no key needed.', icon: 'M15 7a4 4 0 11-3.4 6.1L9 15.7V18H6v-3l5.9-5.9A4 4 0 0115 7z' },
]

export default function Overview() {
  const [user] = useState(() => getSessionUser())
  const [stats, setStats] = useState({ history: [], chartData: [], quota: {} })
  const [loading, setLoading] = useState(true)
  const [backendOnline, setBackendOnline] = useState(null)
  const [error, setError] = useState(null)
  const [sort, setSort] = useState({ key: 'createdAt', dir: 'desc' })
  const [showTwoFactorPrompt, setShowTwoFactorPrompt] = useState(false)
  const navigate = useNavigate()

  const signedIn = hasSession()

  const fetchStats = useCallback(async () => {
    try {
      const tz = encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')
      const res = await fetch(`${API_BASE}/auth/stats?tz=${tz}`, withSession())
      if (!res.ok) {
        setBackendOnline(false)
        setError(res.status === 401 ? 'Your session expired. Sign in again to see your history.' : 'The backend did not answer.')
        return
      }
      const data = await res.json()
      setStats(data)
      setBackendOnline(true)
      setError(null)
    } catch (e) {
      setBackendOnline(false)
      setError('Could not reach the backend.')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!signedIn) return undefined
    fetchStats()
    const id = setInterval(fetchStats, 15000)
    return () => clearInterval(id)
  }, [signedIn, fetchStats])

  useEffect(() => {
    if (!signedIn) return undefined
    let cancelled = false
    ;(async () => {
      try {
        const res = await fetch(`${API_BASE}/2fa/status`, withSession())
        const data = await res.json()
        if (!cancelled && res.ok && data.shouldPrompt) setShowTwoFactorPrompt(true)
      } catch (e) {
        /* the offer is optional, a failed check just means no offer */
      }
    })()
    return () => {
      cancelled = true
    }
  }, [signedIn])

  const dismissTwoFactorPrompt = async () => {
    setShowTwoFactorPrompt(false)
    try {
      await fetch(`${API_BASE}/2fa/dismiss-prompt`, withSession({ method: 'POST' }))
    } catch (e) {
      /* asked again next time, which is the safe failure */
    }
  }

  const history = Array.isArray(stats.history) ? stats.history : []
  const rows = React.useMemo(() => {
    const dir = sort.dir === 'asc' ? 1 : -1
    const value = (row) => {
      if (sort.key === 'createdAt') return new Date(row.createdAt || 0).getTime()
      if (sort.key === 'durationMs') return row.durationMs == null ? -1 : row.durationMs
      return String(row[sort.key] ?? '')
    }
    return [...history].sort((a, b) => {
      const av = value(a)
      const bv = value(b)
      if (typeof av === 'number' && typeof bv === 'number') return (av - bv) * dir
      return String(av).localeCompare(String(bv)) * dir
    })
  }, [history, sort])

  const onSort = (key) =>
    setSort((prev) => (prev.key === key ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: key === 'createdAt' ? 'desc' : 'asc' }))

  if (!signedIn) return <Navigate to="/login" replace />

  return (
    <AppShell
      user={user}
      crumb="console / overview"
      backendOnline={backendOnline}
      historyCount={stats.totalScans ?? null}
    >
      <div className="space-y-4">
        <header className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-[17px] font-semibold text-white leading-tight">Overview</h1>
            <p className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-ink-500 mt-1">
              {stats.lastScan ? `last scan ${relativeTime(stats.lastScan)} · ${formatStamp(stats.lastScan)}` : 'no scans recorded yet'}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => fetchStats()}
              className="btn-ghost px-3 py-[7px] font-mono text-[10.5px] tracking-[0.1em]"
              title="Refresh the numbers on this page"
            >
              REFRESH
            </button>
            <Link to="/scan" className="btn-accent px-4 py-[7px] font-mono text-[10.5px] tracking-[0.1em]">
              NEW SCAN →
            </Link>
          </div>
        </header>

        {error && (
          <div className="panel border-red-500/30 bg-red-500/5 px-3 py-2" role="alert">
            <p className="font-mono text-[11px] text-red-200">{error}</p>
          </div>
        )}

        <StatTiles stats={stats} loading={loading && !stats.totalScans} />

        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_340px] gap-4">
          <ActivityChart chartData={stats.chartData || []} />
          <RecentScans rows={history} />
        </div>

        {/* Phones get Recent scans above, which is the same list cut short, and
            the full history is one tap away in the rail - so this block is
            desktop and tablet only (the table turns into cards below md, and
            the two lists read as the same thing stacked twice). */}
        <section className="panel hidden md:block" aria-label="Scan history">
          <div className="panel-head flex-wrap gap-y-1">
            <h2 className="panel-title">Scan history</h2>
            <div className="flex items-center gap-3 ml-auto">
              <span className="panel-meta hidden sm:inline">
                {stats.totalScans || 0} total · {stats.threatsDetected || 0} threat{(stats.threatsDetected || 0) === 1 ? '' : 's'}
              </span>
              <Link to="/scans" className="panel-meta link-quiet hover:underline whitespace-nowrap">
                full history →
              </Link>
            </div>
          </div>
          <ScanTable
            rows={rows}
            sort={sort}
            onSort={onSort}
            loading={loading}
            empty={
              <div className="px-4 py-10 text-center">
                <p className="text-[13px] text-ink-200">Nothing scanned yet</p>
                <p className="text-[11.5px] text-ink-400 mt-1 max-w-[380px] mx-auto">
                  A scan lands here with its verdict, how many engines flagged it, how long it took and when. A URL scan needs no
                  API key: paste any link.
                </p>
                <div className="mt-3 flex items-center justify-center gap-2">
                  <button
                    type="button"
                    onClick={() => navigate('/scan')}
                    className="btn-accent px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em]"
                  >
                    SCAN A URL →
                  </button>
                  <Link to="/scans" className="btn-ghost px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em]">
                    HOW IT WORKS
                  </Link>
                </div>
              </div>
            }
          />
        </section>

        <section aria-label="Scanning tools" className="grid md:grid-cols-3 gap-3">
          {TOOLS.map((tool) => (
            <Link
              key={tool.type}
              to={`/scan?type=${tool.type}`}
              className="panel p-4 text-left hover:border-line-strong hover:bg-ink-850 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-500/40"
            >
              <div className="flex items-center gap-2 mb-2">
                <svg className="w-4 h-4 text-accent-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
                  <path d={tool.icon} strokeLinecap="round" strokeLinejoin="round" />
                </svg>
                <h3 className="text-[13px] font-semibold text-ink-100">{tool.label}</h3>
              </div>
              <p className="text-[11.5px] text-ink-400 mb-3 leading-relaxed">{tool.desc}</p>
              <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-accent-500">open scanner →</span>
            </Link>
          ))}
        </section>
      </div>

      <TwoFactorPrompt isOpen={showTwoFactorPrompt} onClose={() => setShowTwoFactorPrompt(false)} onDismiss={dismissTwoFactorPrompt} />
    </AppShell>
  )
}
