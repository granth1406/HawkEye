import React, { useCallback, useEffect, useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import AppShell from '../components/AppShell'
import { API_BASE } from '../lib/api'

/* Threat News: live threat entries from the feeds HawkEye already keeps, mixed
   with headlines from a fixed list of security news feeds. One list, newest
   first, every row expands in place. Simple mode is a plain-language rewrite of
   the same fields - a fixed mapping, not a generated summary. */

const MODE_KEY = 'hawkeye_news_mode'

const readSession = () => {
  try {
    return { token: localStorage.getItem('hawkeye_token'), user: localStorage.getItem('hawkeye_user') }
  } catch (e) {
    return { token: null, user: null }
  }
}

const readMode = () => {
  try {
    return localStorage.getItem(MODE_KEY) === 'expert' ? 'expert' : 'simple'
  } catch (e) {
    return 'simple'
  }
}

const when = (iso) => {
  if (!iso) return 'time unknown'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return 'time unknown'
  const mins = Math.round((Date.now() - d.getTime()) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins} min ago`
  if (mins < 60 * 24) return `${Math.round(mins / 60)} h ago`
  return new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }).format(d)
}

const stamp = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
  }).format(d)
}

const SourceChip = ({ source }) => {
  const tone =
    source.state === 'live'
      ? 'text-accent-400 border-accent-600/40 bg-accent-600/10'
      : source.state === 'cached'
      ? 'text-yellow-200 border-yellow-400/40 bg-yellow-400/10'
      : 'text-ink-400 border-ink-700 bg-ink-800/40'
  const label =
    source.state === 'live'
      ? `${source.itemCount}`
      : source.state === 'cached'
      ? `cached · ${when(source.fetchedAt)}`
      : source.state === 'not-configured'
      ? 'no key'
      : 'unavailable'
  return (
    <span className={`inline-flex items-center gap-1.5 border rounded px-2 py-[3px] font-mono text-[10px] ${tone}`}>
      {source.name}
      <span className="opacity-70">{label}</span>
    </span>
  )
}

const Field = ({ label, children }) => (
  <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
    <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500">{label}</span>
    <span className="font-mono text-[11px] text-ink-200 break-all min-w-0">{children}</span>
  </div>
)

export default function ThreatNews() {
  const initial = readSession()
  const [token] = useState(initial.token)
  const [user] = useState(initial.user)
  const [mode, setMode] = useState(readMode)
  const [data, setData] = useState(null)
  const [error, setError] = useState(null)
  const [openId, setOpenId] = useState(null)
  const navigate = useNavigate()

  const load = useCallback(async () => {
    const tk = readSession().token
    if (!tk) return
    try {
      const res = await fetch(`${API_BASE}/news`, { headers: { Authorization: `Bearer ${tk}` } })
      const body = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(body.error || `status ${res.status}`)
      setData(body)
      setError(null)
    } catch (err) {
      setError(err.message)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  const changeMode = (next) => {
    setMode(next)
    try {
      localStorage.setItem(MODE_KEY, next)
    } catch (e) {
      /* private mode: the choice lasts for this visit */
    }
  }

  const handleLogout = () => {
    localStorage.removeItem('hawkeye_token')
    localStorage.removeItem('hawkeye_user')
    navigate('/')
  }

  if (!token) return <Navigate to="/login" replace />

  const items = data?.items || []
  const sources = data?.sources || []

  return (
    <AppShell user={user} token={token} crumb="console / threat news" onLogout={handleLogout}>
      <div className="max-w-4xl">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h1 className="text-[22px] font-semibold text-white leading-tight">Threat news</h1>
            <p className="text-[12.5px] text-ink-300 mt-1">
              Live threat entries and security headlines in one list, newest first. Every row opens in place.
            </p>
          </div>

          <div className="flex items-center gap-1 bg-ink-950 border border-line-strong rounded-md p-[3px]" role="group" aria-label="Reading mode">
            {[
              ['simple', 'Simple'],
              ['expert', 'Expert'],
            ].map(([id, label]) => (
              <button
                key={id}
                type="button"
                aria-pressed={mode === id}
                onClick={() => changeMode(id)}
                className={`px-3 py-[6px] rounded font-mono text-[10.5px] uppercase tracking-[0.1em] transition-colors ${
                  mode === id ? 'bg-accent-500 text-[#06120b] font-semibold' : 'text-ink-400 hover:text-ink-200'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <p className="mt-2 text-[11px] text-ink-500">
          Simple rewrites the same facts in plain words with a fixed mapping - it is not a generated summary. Expert shows the
          fields as the feeds publish them.
        </p>

        {/* Sources */}
        <div className="mt-4 flex flex-wrap gap-1.5" aria-label="News sources">
          {sources.map((s) => (
            <SourceChip key={s.id} source={s} />
          ))}
          {!sources.length && !error && <span className="font-mono text-[10px] text-ink-500">loading sources…</span>}
        </div>

        {error && (
          <p role="alert" className="mt-3 panel-sunken p-3 text-[12px] text-red-300">
            Could not load the news list: {error}. Nothing is lost - try again in a moment.
          </p>
        )}

        {!error && data && items.length === 0 && (
          <p className="mt-3 panel-sunken p-3 text-[12px] text-ink-300">
            No items right now: every source is empty or unavailable. The strip above says which.
          </p>
        )}

        <ul className="mt-4 space-y-2">
          {items.map((item) => {
            const open = openId === item.id
            const isThreat = item.kind === 'threat'
            return (
              <li key={item.id} className="panel overflow-hidden">
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => setOpenId(open ? null : item.id)}
                  className="w-full text-left px-3 py-2.5 flex items-start gap-2.5 hover:bg-ink-850/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-accent-500/50"
                >
                  <span
                    aria-hidden="true"
                    className={`mt-[3px] font-mono text-[10px] shrink-0 ${open ? 'text-accent-400' : 'text-ink-500'}`}
                  >
                    {open ? '▾' : '▸'}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span
                        className={`font-mono text-[9.5px] uppercase tracking-[0.08em] border rounded px-1.5 py-[1px] ${
                          isThreat ? 'text-red-300 border-red-500/40 bg-red-500/10' : 'text-ink-300 border-ink-700'
                        }`}
                      >
                        {/* Simple mode never shows the raw type: no jargon in that view. */}
                        {mode === 'simple'
                          ? item.plain?.label || (isThreat ? 'Reported' : 'News')
                          : isThreat
                          ? item.threatType || 'threat'
                          : 'news'}
                      </span>
                      <span className="font-mono text-[10px] text-ink-500">{item.source || item.feed}</span>
                      <span className="font-mono text-[10px] text-ink-500">{when(item.publishedAt)}</span>
                    </span>
                    <span className="mt-1 block text-[12.5px] text-ink-100 leading-snug">
                      {mode === 'simple' ? (isThreat ? item.plain?.sentence : item.title) : (isThreat ? item.value : item.title)}
                    </span>

                  </span>
                </button>

                {open && (
                  <div className="px-3 pb-3 pt-1 border-t border-line-soft">
                    {mode === 'simple' ? (
                      <div className="space-y-1.5">
                        {/* The sentence is already on the row: the panel adds
                            what to do, or the article text for a headline. */}
                        {isThreat ? (
                          item.plain?.action ? (
                            <p className="text-[12px] text-accent-300 leading-relaxed">{item.plain.action}</p>
                          ) : (
                            <p className="text-[12px] text-ink-300 leading-relaxed">Nothing to do unless you have already opened it.</p>
                          )
                        ) : (
                          <p className="text-[12px] text-ink-200 leading-relaxed">
                            {item.body || 'This feed published no summary for this item.'}
                          </p>
                        )}
                        <p className="font-mono text-[10px] text-ink-500">
                          {item.source || item.feed} · {stamp(item.publishedAt)}
                        </p>
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {isThreat ? (
                          <>
                            <Field label="value">{item.value}</Field>
                            {item.host && <Field label="host">{item.host}</Field>}
                            <Field label="type">{item.threatType || '—'}</Field>
                            <Field label="tags">{(item.tags || []).join(', ') || '—'}</Field>
                            <Field label="feed">{item.feed}</Field>
                            <Field label="first seen">{stamp(item.firstSeen)}</Field>
                            <Field label="last seen">{stamp(item.lastSeen)}</Field>
                            <Field label="still online">
                              {item.online === null ? 'not re-checked (listed live by the feed)' : item.online ? 'yes' : 'no'}
                            </Field>
                            <p className="text-[11.5px] text-ink-300 leading-relaxed pt-1">{item.plain?.sentence}</p>
                          </>
                        ) : (
                          <>
                            <Field label="source">{item.source}</Field>
                            <Field label="published">{stamp(item.publishedAt)}</Field>
                            <Field label="content">{item.hasFullContent ? 'full article from the feed' : 'summary from the feed'}</Field>
                            <p className="text-[12px] text-ink-200 leading-relaxed pt-1 break-words">
                              {item.body || 'This feed published no summary for this item.'}
                            </p>
                          </>
                        )}
                        {item.url && (
                          <a
                            href={item.url}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-block font-mono text-[10.5px] text-accent-400 hover:underline break-all"
                          >
                            open at the source →
                          </a>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      </div>
    </AppShell>
  )
}
