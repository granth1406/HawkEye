import React, { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, Navigate } from 'react-router-dom'
import AppShell from '../components/AppShell'
import ScanTable from '../components/console/ScanTable'
import { fetchScans } from '../lib/scans'
import { getSessionUser, hasSession } from '../lib/api'

/* The full history: every scan this account has, filterable and sorted by the
   server so a page is never sorted differently from the one before it. */

const PAGE = 25

const TYPES = [
  { value: '', label: 'All types' },
  { value: 'url', label: 'URL' },
  { value: 'file', label: 'File' },
  { value: 'password', label: 'Password' },
]

const VERDICTS = [
  { value: '', label: 'Any verdict' },
  { value: 'malicious', label: 'Malicious' },
  { value: 'suspicious', label: 'Suspicious' },
  { value: 'safe', label: 'Clean' },
  { value: 'unknown', label: 'Not checked' },
]

export default function Scans() {
  const [user] = useState(() => getSessionUser())
  const [rows, setRows] = useState([])
  const [total, setTotal] = useState(0)
  const [hasMore, setHasMore] = useState(false)
  const [loading, setLoading] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState(null)
  const [type, setType] = useState('')
  const [verdict, setVerdict] = useState('')
  const [search, setSearch] = useState('')
  const [q, setQ] = useState('')
  const [sort, setSort] = useState({ key: 'createdAt', dir: 'desc' })

  const signedIn = hasSession()

  // Typing filters on a delay; picking a dropdown does not.
  useEffect(() => {
    const id = setTimeout(() => setQ(search.trim()), 250)
    return () => clearTimeout(id)
  }, [search])

  const load = useCallback(
    async (offset) => {
      const first = offset === 0
      if (first) setLoading(true)
      else setLoadingMore(true)
      try {
        const data = await fetchScans({ limit: PAGE, offset, type, verdict, q, sort: sort.key, dir: sort.dir })
        setRows((prev) => (first ? data.scans : [...prev, ...data.scans]))
        setTotal(data.total)
        setHasMore(data.hasMore)
        setError(null)
      } catch (e) {
        setError(e.status === 401 ? 'Your session expired. Sign in again.' : e.message)
      } finally {
        setLoading(false)
        setLoadingMore(false)
      }
    },
    [type, verdict, q, sort],
  )

  useEffect(() => {
    if (!signedIn) return
    load(0)
  }, [signedIn, load])

  const onSort = (key) =>
    setSort((prev) => (prev.key === key ? { key, dir: prev.dir === 'asc' ? 'desc' : 'asc' } : { key, dir: key === 'createdAt' ? 'desc' : 'asc' }))

  const filtered = Boolean(q || type || verdict)
  const empty = useMemo(
    () => (
      <div className="px-4 py-12 text-center">
        <p className="text-[13px] text-ink-200">{filtered ? 'No scans match those filters' : 'No scans yet'}</p>
        <p className="text-[11.5px] text-ink-400 mt-1 max-w-[420px] mx-auto">
          {filtered
            ? 'Try a wider search: the filter matches the target text, the type and the verdict separately.'
            : 'Every scan you run is kept here with its verdict, the engines that answered, how long it took and when. Run one to fill the table.'}
        </p>
        <div className="mt-3 flex items-center justify-center gap-2">
          {filtered ? (
            <button
              type="button"
              onClick={() => {
                setSearch('')
                setQ('')
                setType('')
                setVerdict('')
              }}
              className="btn-ghost px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em]"
            >
              CLEAR FILTERS
            </button>
          ) : (
            <Link to="/scan" className="btn-accent px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em]">
              RUN A SCAN →
            </Link>
          )}
        </div>
      </div>
    ),
    [filtered],
  )

  if (!signedIn) return <Navigate to="/login" replace />

  return (
    <AppShell user={user} crumb="console / scan history" historyCount={total}>
      <div className="space-y-4">
        <header className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <h1 className="text-[17px] font-semibold text-white leading-tight">Scan history</h1>
            <p className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-ink-500 mt-1">
              {total} report{total === 1 ? '' : 's'}
              {filtered ? ' matching' : ''} · newest first by default
            </p>
          </div>
          <Link to="/scan" className="btn-accent px-4 py-[7px] font-mono text-[10.5px] tracking-[0.1em]">
            NEW SCAN →
          </Link>
        </header>

        <section className="panel">
          <div className="panel-head gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="filter by target"
                aria-label="Filter scans by target"
                className="field w-[210px] px-2.5 py-[5px] font-mono text-[11.5px]"
              />
              <select
                value={type}
                onChange={(e) => setType(e.target.value)}
                aria-label="Filter by type"
                className="field w-[120px] px-2 py-[5px] font-mono text-[11px] uppercase tracking-[0.06em]"
              >
                {TYPES.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.label}
                  </option>
                ))}
              </select>
              <select
                value={verdict}
                onChange={(e) => setVerdict(e.target.value)}
                aria-label="Filter by verdict"
                className="field w-[136px] px-2 py-[5px] font-mono text-[11px] uppercase tracking-[0.06em]"
              >
                {VERDICTS.map((v) => (
                  <option key={v.value} value={v.value}>
                    {v.label}
                  </option>
                ))}
              </select>
            </div>
            <span className="panel-meta">{loading ? 'loading…' : `${rows.length} shown`}</span>
          </div>

          {error && (
            <div className="px-4 py-2 border-b border-red-500/30 bg-red-500/5" role="alert">
              <p className="font-mono text-[11px] text-red-200">{error}</p>
            </div>
          )}

          <ScanTable rows={rows} sort={sort} onSort={onSort} loading={loading} empty={empty} />

          {hasMore && (
            <div className="border-t border-line px-4 py-3 text-center">
              <button
                type="button"
                onClick={() => load(rows.length)}
                disabled={loadingMore}
                className="btn-ghost px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em]"
              >
                {loadingMore ? 'LOADING…' : `LOAD ${Math.min(PAGE, total - rows.length)} MORE`}
              </button>
            </div>
          )}
        </section>
      </div>
    </AppShell>
  )
}
