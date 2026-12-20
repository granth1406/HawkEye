import React, { useState } from 'react'
import { API_BASE } from '../../lib/api'

/* One lookup across every feed that handles the value. Used by the FEEDS tab;
   the Threat Feeds page is settings and status only. */

const stamp = (date) => {
  if (!date) return ''
  const d = new Date(date)
  if (Number.isNaN(d.getTime())) return ''
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
  }).format(d)
}

const ResultPill = ({ result }) => {
  if (result.ok === false) {
    return <span className="pill pill-unknown">{result.reason === 'not_configured' ? 'not configured' : 'unavailable'}</span>
  }
  if (result.found) return <span className="pill pill-malicious">hit</span>
  return <span className="pill pill-safe">clear</span>
}

export default function FeedLookup({ token, onLookupDone }) {
  const [query, setQuery] = useState('')
  const [looking, setLooking] = useState(false)
  const [lookup, setLookup] = useState(null)
  const [error, setError] = useState(null)

  const run = async (e) => {
    e?.preventDefault()
    const value = query.trim()
    if (!value) return
    setLooking(true)
    setError(null)
    setLookup(null)
    try {
      const res = await fetch(`${API_BASE}/feeds/lookup?q=${encodeURIComponent(value)}`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) setError(body.error || `Lookup failed (${res.status}).`)
      else {
        setLookup(body)
        onLookupDone?.()
      }
    } catch (err) {
      setError(err.message)
    } finally {
      setLooking(false)
    }
  }

  return (
    <div className="panel p-3 sm:p-4" aria-label="Threat feed lookup">
      <form onSubmit={run}>
        <label htmlFor="feed-q" className="label-mono">
          Look up a hash, URL, IP or domain
        </label>
        <div className="mt-2 flex flex-col sm:flex-row gap-2">
          <input
            id="feed-q"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="9f2c1d7b… or example.com/login or 8.8.8.8"
            className="field flex-1 min-w-0 font-mono text-[12px]"
            autoComplete="off"
            inputMode="text"
            aria-describedby="feed-hint"
          />
          <button
            type="submit"
            className="btn-accent px-4 py-2 font-mono text-[11px] uppercase tracking-[0.08em] shrink-0"
            disabled={looking || !query.trim()}
          >
            {looking ? 'Checking…' : 'Check all feeds'}
          </button>
        </div>
        <p id="feed-hint" className="mt-2 font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500 leading-relaxed">
          hash → MalwareBazaar · URL → URLhaus + OpenPhish · IP → AbuseIPDB · domain → URLhaus
        </p>
        {error && (
          <p role="alert" className="mt-2 text-[11.5px] text-red-300 break-words">
            {error}
          </p>
        )}
      </form>

      {lookup && (
        <div className="mt-3 panel-sunken p-3 min-w-0">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <p className="label-mono">Result · {lookup.kind}</p>
            <p className="font-mono text-[11px] text-ink-300 break-all max-w-full sm:max-w-[70%] text-right">{lookup.value}</p>
          </div>
          {lookup.results.length === 0 ? (
            <p className="mt-2 text-[12px] text-ink-400">
              No feed handles this kind of value, or none of them is configured.
            </p>
          ) : (
            <ul className="mt-3 divide-y divide-ink-800">
              {lookup.results.map((r) => (
                <li key={r.id} className="py-2 flex flex-wrap items-start justify-between gap-2">
                  <div className="min-w-0 flex-1">
                    <p className="text-[12.5px] text-ink-100">{r.name}</p>
                    <p className="text-[11.5px] text-ink-400 leading-snug break-words">
                      {r.ok === false
                        ? r.reason === 'not_configured'
                          ? 'Not configured on this server.'
                          : `Could not be reached (${r.reason || 'error'}).`
                        : r.detail || 'no detail'}
                    </p>
                    {r.matchType && (
                      <p className="font-mono text-[10.5px] text-ink-500 mt-0.5">
                        matched by {r.matchType === 'exact' ? 'exact URL' : 'hostname'}
                        {r.updatedAt ? ` · feed from ${stamp(r.updatedAt)}` : ''}
                      </p>
                    )}
                  </div>
                  <ResultPill result={r} />
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}
