import React, { useCallback, useEffect, useRef, useState } from 'react'
import { Navigate, useNavigate } from 'react-router-dom'
import AppShell from '../components/AppShell'
import TwoFactorSettings from '../components/TwoFactorSettings'
import { clearSession, endSession, getSessionUser, hasSession } from '../lib/api'
import { changePassword, clearKey, fetchSettings, saveKey } from '../lib/settings'

/* Settings: the account, its keys, and the switches that belong to it.

   The one rule the key cards keep: a saved key is never shown back, not the
   value, not a masked tail, not a length. A row can say "your key" or "server
   key"; the only way to change what it holds is to paste a new one. */

const NEWS_MODE_KEY = 'hawkeye_news_mode'

const stampDate = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: 'short', year: 'numeric' }).format(d)
}

const stampMoment = (iso) => {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  return new Intl.DateTimeFormat('en-GB', {
    day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hour12: false,
  }).format(d)
}

/* ---------------------------------------------------------------- */
/* Small pieces                                                      */
/* ---------------------------------------------------------------- */

function Section({ title, meta, children, className = '' }) {
  return (
    <section className={`panel ${className}`}>
      <div className="panel-head">
        <h2 className="panel-title">{title}</h2>
        {meta ? <span className="panel-meta">{meta}</span> : null}
      </div>
      <div className="p-4">{children}</div>
    </section>
  )
}

function Fact({ label, children }) {
  return (
    <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-1 py-[7px] border-b border-line-soft last:border-b-0">
      <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">{label}</span>
      <span className="text-[12.5px] text-ink-100 text-right break-all">{children}</span>
    </div>
  )
}

function Notice({ tone = 'error', children }) {
  const cls =
    tone === 'success'
      ? 'border-accent-600/40 bg-accent-500/10 text-accent-200'
      : tone === 'info'
      ? 'border-line-strong bg-ink-950 text-ink-300'
      : 'border-red-500/40 bg-red-500/10 text-red-200'
  return (
    <p className={`rounded-md border px-3 py-2 text-[11.5px] ${cls}`} role={tone === 'error' ? 'alert' : 'status'}>
      {children}
    </p>
  )
}

const SOURCE_LABEL = {
  user: 'your key',
  server: 'server key',
  none: 'no key',
}

function StatePill({ source }) {
  const cls = source === 'user' ? 'pill pill-safe' : source === 'server' ? 'pill pill-unknown' : 'pill pill-suspicious'
  return <span className={cls}>{SOURCE_LABEL[source] || source}</span>
}

/* ---------------------------------------------------------------- */
/* One editable key                                                  */
/* ---------------------------------------------------------------- */

function KeyCard({ row, onChanged, notify }) {
  const [editing, setEditing] = useState(false)
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)
  const [confirming, setConfirming] = useState(false)
  const inputRef = useRef(null)

  useEffect(() => {
    if (editing) inputRef.current?.focus()
  }, [editing])

  const startEdit = () => {
    setEditing(true)
    setConfirming(false)
    setError(null)
    setValue('')
  }

  const cancel = () => {
    setEditing(false)
    setValue('')
    setError(null)
  }

  const submit = async (e) => {
    e.preventDefault()
    if (!value.trim()) {
      setError('Paste the key first.')
      return
    }
    setBusy(true)
    setError(null)
    try {
      const body = await saveKey(row.id, value.trim())
      onChanged(body.key)
      // The value is dropped here and never held again: it is not in state, not
      // in the DOM and not in any response.
      setValue('')
      setEditing(false)
      notify('success', body.message || `${row.label} key saved.`)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    setBusy(true)
    setError(null)
    try {
      const body = await clearKey(row.id)
      onChanged(body.key)
      setConfirming(false)
      notify('success', body.message || `Your ${row.label} key is gone.`)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="panel-sunken p-3">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="text-[13px] font-medium text-ink-100">{row.label}</h3>
            <StatePill source={row.source} />
          </div>
          <p className="mt-1 text-[11.5px] text-ink-400 max-w-[52ch]">{row.usedBy}</p>
          <p className="mt-1 font-mono text-[10px] text-ink-500 break-all">
            {row.envVars.join(' · ')}
            {row.custom && row.updatedAt ? ` · saved ${stampMoment(row.updatedAt)}` : ''}
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {!editing && (
            <button type="button" onClick={startEdit} className="btn-ghost px-2.5 py-1 font-mono text-[10px] tracking-[0.08em]">
              {row.custom ? 'REPLACE' : 'ADD KEY'}
            </button>
          )}
          {row.custom && !editing && !confirming && (
            <button type="button" onClick={() => setConfirming(true)} className="btn-danger px-2.5 py-1 font-mono text-[10px] tracking-[0.08em]">
              CLEAR
            </button>
          )}
        </div>
      </div>

      {editing && (
        <form onSubmit={submit} className="mt-3 space-y-2">
          <label className="block">
            <span className="label-mono">New {row.label} key</span>
            <input
              ref={inputRef}
              type="password"
              name={`key-${row.id}`}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={row.placeholder}
              autoComplete="off"
              spellCheck="false"
              autoCapitalize="off"
              autoCorrect="off"
              className="field mt-1 px-2.5 py-1.5 font-mono text-[12px]"
            />
          </label>
          <p className="text-[11px] text-ink-400">
            Stored encrypted and never shown again, so make sure it is the one you meant. It replaces the key this
            account uses now.
          </p>
          {error && <Notice>{error}</Notice>}
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={busy} className="btn-accent px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
              {busy ? 'SAVING…' : 'SAVE KEY'}
            </button>
            <button type="button" onClick={cancel} disabled={busy} className="btn-ghost px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
              CANCEL
            </button>
            {row.help && (
              <a href={row.help} target="_blank" rel="noreferrer" className="link-quiet self-center font-mono text-[10px] tracking-[0.06em]">
                where to get one →
              </a>
            )}
          </div>
        </form>
      )}

      {confirming && !editing && (
        <div className="mt-3 space-y-2">
          <p className="text-[11.5px] text-ink-300">
            {row.source === 'server'
              ? `Remove your key? The server's ${row.label} key is used again.`
              : `Remove your key? No ${row.label} key will be set, and anything that needs one will say so.`}
          </p>
          {error && <Notice>{error}</Notice>}
          <div className="flex gap-2">
            <button type="button" onClick={remove} disabled={busy} className="btn-danger px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
              {busy ? 'CLEARING…' : 'CLEAR MY KEY'}
            </button>
            <button type="button" onClick={() => setConfirming(false)} disabled={busy} className="btn-ghost px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
              KEEP IT
            </button>
          </div>
        </div>
      )}

      {error && !editing && !confirming && <div className="mt-2"><Notice>{error}</Notice></div>}
    </div>
  )
}

/* ---------------------------------------------------------------- */
/* Password                                                          */
/* ---------------------------------------------------------------- */

function PasswordForm({ hasPassword }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState(null)

  const submit = async (e) => {
    e.preventDefault()
    setMessage(null)
    if (next !== confirm) {
      setMessage({ tone: 'error', text: 'The two new passwords do not match.' })
      return
    }
    setBusy(true)
    try {
      const body = await changePassword(current, next)
      setCurrent('')
      setNext('')
      setConfirm('')
      setMessage({ tone: 'success', text: body.message || 'Password changed.' })
    } catch (err) {
      setMessage({ tone: 'error', text: err.message })
    } finally {
      setBusy(false)
    }
  }

  if (!hasPassword) {
    return (
      <Notice tone="info">
        This account signs in with Google, so there is no password here to change. Sign-in is managed by Google.
      </Notice>
    )
  }

  return (
    <form onSubmit={submit} className="space-y-2.5">
      <label className="block">
        <span className="label-mono">Current password</span>
        <input
          type="password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          autoComplete="current-password"
          className="field mt-1 px-2.5 py-1.5 text-[12.5px]"
          required
        />
      </label>
      <label className="block">
        <span className="label-mono">New password</span>
        <input
          type="password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          autoComplete="new-password"
          className="field mt-1 px-2.5 py-1.5 text-[12.5px]"
          required
        />
      </label>
      <label className="block">
        <span className="label-mono">New password again</span>
        <input
          type="password"
          value={confirm}
          onChange={(e) => setConfirm(e.target.value)}
          autoComplete="new-password"
          className="field mt-1 px-2.5 py-1.5 text-[12.5px]"
          required
        />
      </label>
      <p className="text-[11px] text-ink-400">
        At least 8 characters, and not one of the common passwords. Sessions already signed in elsewhere keep working
        until they expire, up to 7 days.
      </p>
      {message && <Notice tone={message.tone}>{message.text}</Notice>}
      <button type="submit" disabled={busy} className="btn-accent px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
        {busy ? 'CHANGING…' : 'CHANGE PASSWORD'}
      </button>
    </form>
  )
}

/* ---------------------------------------------------------------- */
/* Allowance                                                         */
/* ---------------------------------------------------------------- */

function AllowanceBar({ used, limit, label }) {
  const pct = limit > 0 ? Math.min(100, Math.round((used / limit) * 100)) : 0
  return (
    <div className="py-2">
      <div className="flex items-baseline justify-between gap-2">
        <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">{label}</span>
        <span className="font-mono text-[11px] text-ink-200 num">
          {used} / {limit}
        </span>
      </div>
      <div className="mt-1 h-[4px] w-full rounded-full bg-ink-800 overflow-hidden">
        <span className={`block h-full ${pct >= 100 ? 'bg-red-400' : 'bg-accent-500'}`} style={{ width: `${Math.max(2, pct)}%` }} />
      </div>
    </div>
  )
}

/* ---------------------------------------------------------------- */
/* Page                                                              */
/* ---------------------------------------------------------------- */

export default function Settings() {
  const [user] = useState(() => getSessionUser())
  const [data, setData] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [toast, setToast] = useState(null)
  const [newsMode, setNewsMode] = useState(() => {
    try {
      return localStorage.getItem(NEWS_MODE_KEY) === 'expert' ? 'expert' : 'simple'
    } catch (e) {
      return 'simple'
    }
  })
  const navigate = useNavigate()
  const signedIn = hasSession()

  const notify = useCallback((tone, text) => {
    setToast({ tone, text })
    setTimeout(() => setToast(null), 6000)
  }, [])

  const load = useCallback(async () => {
    try {
      const body = await fetchSettings()
      setData(body)
      setError(null)
    } catch (err) {
      setError(err.status === 401 ? 'Your session expired. Sign in again.' : err.message)
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (signedIn) load()
  }, [signedIn, load])

  const onKeyChanged = (row) => {
    setData((prev) => {
      if (!prev) return prev
      return { ...prev, keys: prev.keys.map((k) => (k.id === row.id ? row : k)) }
    })
  }

  const changeNewsMode = (next) => {
    setNewsMode(next)
    try {
      localStorage.setItem(NEWS_MODE_KEY, next)
    } catch (e) {
      /* private mode: the choice lasts for this visit */
    }
  }

  const handleLogout = () => {
    endSession()
    clearSession()
    navigate('/')
  }

  if (!signedIn) return <Navigate to="/login" replace />

  const account = data?.account || null
  const keys = data?.keys || []
  const quota = data?.quota || null

  return (
    <AppShell user={user} crumb="settings" token={user} onLogout={handleLogout}>
      <div className="max-w-[1180px] mx-auto space-y-3">
        <div className="flex flex-wrap items-end justify-between gap-2">
          <div>
            <h1 className="text-[17px] font-semibold text-white">Settings</h1>
            <p className="text-[12px] text-ink-400 mt-0.5">
              Your account, your API keys, and the allowance your scans run on.
            </p>
          </div>
          <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">
            {loading ? 'reading account…' : error ? 'could not read settings' : 'signed in'}
          </span>
        </div>

        {toast && <Notice tone={toast.tone}>{toast.text}</Notice>}
        {error && <Notice>{error}</Notice>}

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 items-start">
          {/* Keys: the widest column, because it is the reason the page exists */}
          <Section
            title="API keys"
            meta={`${keys.filter((k) => k.custom).length} of ${keys.length} yours`}
            className="lg:col-span-2"
          >
            <div className="space-y-2">
              <p className="text-[11.5px] text-ink-400">
                A key saved here is used for this account's scans instead of the server's. Nothing saved is ever shown
                back, not even in part, so the only way to change one is to paste a new one.
              </p>
              {keys.map((row) => (
                <KeyCard key={row.id} row={row} onChanged={onKeyChanged} notify={notify} />
              ))}
              {!loading && keys.length === 0 && <Notice tone="info">No editable keys on this server.</Notice>}
              <p className="text-[11px] text-ink-500 border-t border-line-soft pt-2">
                MongoDB, the JWT secret, the encryption key and ClamAV are server settings. They are not editable here,
                and no page can change them.
              </p>
            </div>
          </Section>

          <div className="space-y-3">
            <Section title="Account" meta={account?.emailVerified ? 'verified' : 'unverified'}>
              {account ? (
                <div>
                  <Fact label="Name">{account.name}</Fact>
                  <Fact label="Email">{account.email}</Fact>
                  <Fact label="Sign-in">{account.signIn === 'google' ? 'Google' : 'Email and password'}</Fact>
                  <Fact label="Member since">{stampDate(account.memberSince)}</Fact>
                </div>
              ) : (
                <p className="text-[12px] text-ink-400">{loading ? 'Reading…' : 'Not available.'}</p>
              )}
            </Section>

            <Section title="Scan allowance" meta={quota ? `${quota.scansRemaining} left today` : ''}>
              {quota ? (
                <div>
                  <AllowanceBar used={quota.scansUsed} limit={quota.scansLimit} label="Scans today" />
                  <AllowanceBar used={quota.uploadsUsed} limit={quota.uploadsLimit} label="Uploads today" />
                  <Fact label="Burst limit">{quota.scansPerHour} scans an hour</Fact>
                  <Fact label="Resets">{stampMoment(quota.resetsAt)}</Fact>
                </div>
              ) : (
                <p className="text-[12px] text-ink-400">{loading ? 'Reading…' : 'Not available.'}</p>
              )}
            </Section>
          </div>

          <div className="lg:col-span-2">
            <Section title="Security" meta={account?.twoFactorEnabled ? 'two-factor on' : 'two-factor off'}>
              <div className="space-y-3">
                <TwoFactorSettings token={user} />
                <div className="panel-sunken p-3">
                  <h3 className="text-[13px] font-medium text-ink-100 mb-2">Change password</h3>
                  <PasswordForm hasPassword={Boolean(account?.hasPassword)} />
                </div>
              </div>
            </Section>
          </div>

          <Section title="Preferences">
            <div>
              <p className="label-mono">Threat News view</p>
              <p className="text-[11.5px] text-ink-400 mt-1">
                Simple writes each entry out in plain language; expert keeps the raw fields.
              </p>
              <div className="mt-2 flex gap-2">
                {[
                  ['simple', 'Simple'],
                  ['expert', 'Expert'],
                ].map(([id, label]) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => changeNewsMode(id)}
                    aria-pressed={newsMode === id}
                    className={`px-2.5 py-1 rounded-md border font-mono text-[10px] tracking-[0.08em] ${
                      newsMode === id
                        ? 'border-accent-600/50 bg-accent-500/10 text-accent-400'
                        : 'border-line-strong bg-ink-850 text-ink-300 hover:text-white'
                    }`}
                  >
                    {label.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>
          </Section>
        </div>
      </div>
    </AppShell>
  )
}
