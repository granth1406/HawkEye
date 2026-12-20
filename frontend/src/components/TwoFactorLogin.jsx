import React, { useEffect, useState } from 'react'
import { LockIcon, ExclamationIcon } from './Icons'
import { API_BASE, rememberUser, withSession } from '../lib/api'

/**
 * Seconds left on a server-side lock, ticking down to zero.
 *
 * Computed during render rather than stored: storing it left one render where
 * the value was still 0, and that render is exactly the one that decided whether
 * to show the lock at all. The ticker only exists to force a re-render.
 */
function useCountdown(target) {
  const [, tick] = useState(0)
  useEffect(() => {
    if (!target) return undefined
    const id = setInterval(() => tick((n) => n + 1), 1000)
    return () => clearInterval(id)
  }, [target])
  if (!target) return 0
  return Math.max(0, Math.ceil((new Date(target).getTime() - Date.now()) / 1000))
}

const mmss = (seconds) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`

/**
 * The second step of signing in.
 *
 * Three states the server can put us in, all shown plainly: a wrong code with a
 * count of attempts left, a locked account with a live countdown, and the rate
 * limiter's own 429.
 */
export default function TwoFactorLogin({ userId, onSuccess, onBack }) {
  const [token, setToken] = useState('')
  const [useBackupCode, setUseBackupCode] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [attemptsRemaining, setAttemptsRemaining] = useState(null)
  const [lockedUntil, setLockedUntil] = useState(null)
  const left = useCountdown(lockedUntil)
  const locked = Boolean(lockedUntil) && left > 0

  const verify2FA = async (e) => {
    e.preventDefault()
    if (locked) return
    if (!token.trim()) {
      setError('Enter your code')
      return
    }

    setLoading(true)
    setError('')
    try {
      const response = await fetch(`${API_BASE}/2fa/verify-login`, withSession({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ userId, token: token.replace(/\s/g, ''), useBackupCode }),
      }))
      const data = await response.json()

      if (!response.ok) {
        // 429 covers both the per-account lock and the per-address limiter; the
        // server says which, and when to try again.
        if (data.lockedUntil) {
          setLockedUntil(data.lockedUntil)
          setToken('')
          throw new Error(data.error || 'Too many incorrect codes.')
        }
        if (data.code === 'RATE_LIMITED') {
          const until = new Date(Date.now() + (data.retryAfterSeconds || 60) * 1000).toISOString()
          setLockedUntil(until)
          setToken('')
          throw new Error(data.error || 'Too many attempts from this address.')
        }
        if (typeof data.attemptsRemaining === 'number') setAttemptsRemaining(data.attemptsRemaining)
        throw new Error(data.error || 'Invalid code')
      }

      setAttemptsRemaining(null)
      setLockedUntil(null)
      // The session arrived as an httpOnly cookie; only the display name is kept.
      rememberUser(data.user.name || data.user.email)
      onSuccess(data)
    } catch (err) {
      setError(err.message || 'Invalid code')
    } finally {
      setLoading(false)
    }
  }

  // When the countdown runs out the form unlocks itself, without a reload. The
  // timer is scheduled from the deadline, so it cannot fire before the lock has
  // even started.
  useEffect(() => {
    if (!lockedUntil) return undefined
    const msLeft = Math.max(0, new Date(lockedUntil).getTime() - Date.now())
    const id = setTimeout(() => {
      setLockedUntil(null)
      setError('')
    }, msLeft + 50)
    return () => clearTimeout(id)
  }, [lockedUntil])

  return (
    <div className="space-y-4">
      <div className="flex items-start gap-3">
        <div className="bg-accent-500/10 border border-accent-600/30 p-2 rounded-md">
          <LockIcon className="w-4 h-4 text-accent-400" aria-hidden="true" />
        </div>
        <div>
          <h2 className="text-[15px] font-semibold text-ink-100">Two-factor authentication</h2>
          <p className="text-[11.5px] text-ink-400">Enter the code from your authenticator app</p>
        </div>
      </div>

      {error && (
        <div className="flex gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-2.5" role="alert">
          <ExclamationIcon className="w-4 h-4 text-red-300 shrink-0 mt-0.5" aria-hidden="true" />
          <div className="min-w-0">
            <p className="text-[11.5px] text-red-200">{error}</p>
            {typeof attemptsRemaining === 'number' && attemptsRemaining > 0 && (
              <p className="text-[10.5px] text-red-300/80 mt-0.5">
                {attemptsRemaining} attempt{attemptsRemaining === 1 ? '' : 's'} left before the account is locked.
              </p>
            )}
          </div>
        </div>
      )}

      {locked && (
        <div className="rounded-md border border-yellow-400/40 bg-yellow-400/10 p-2.5" role="status" aria-live="polite">
          <p className="text-[11.5px] text-yellow-100">
            Too many incorrect codes. Try again in <span className="font-mono font-semibold">{mmss(left)}</span>.
          </p>
          <p className="text-[10.5px] text-yellow-200/70 mt-0.5">
            The form unlocks by itself when the countdown ends, or use a backup code from a different network.
          </p>
        </div>
      )}

      <form onSubmit={verify2FA} className="space-y-3">
        {!useBackupCode ? (
          <div>
            <label className="label-mono block mb-1.5" htmlFor="twofa-code">6-digit code</label>
            <input
              id="twofa-code"
              type="text"
              inputMode="numeric"
              maxLength={6}
              placeholder="000000"
              value={token}
              onChange={(e) => setToken(e.target.value.replace(/\D/g, ''))}
              disabled={locked}
              autoFocus
              className="field w-full px-3 py-2 text-center font-mono text-[20px] tracking-[0.3em] disabled:opacity-50"
            />
            <p className="text-[10.5px] text-ink-500 mt-1">Codes change every 30 seconds.</p>
          </div>
        ) : (
          <div>
            <label className="label-mono block mb-1.5" htmlFor="twofa-backup">Backup code</label>
            <input
              id="twofa-backup"
              type="text"
              placeholder="XXXXXXXX"
              value={token}
              onChange={(e) => setToken(e.target.value.toUpperCase().replace(/[^A-F0-9]/g, ''))}
              disabled={locked}
              autoFocus
              className="field w-full px-3 py-2 text-center font-mono text-[16px] tracking-[0.2em] disabled:opacity-50"
            />
            <p className="text-[10.5px] text-ink-500 mt-1">Each backup code works once.</p>
          </div>
        )}

        <button
          type="submit"
          disabled={loading || locked || (useBackupCode ? token.length < 8 : token.length !== 6)}
          className="btn-accent w-full py-2 font-mono text-[11px] tracking-[0.1em]"
        >
          {loading ? 'VERIFYING…' : 'VERIFY'}
        </button>
      </form>

      <div className="flex flex-col gap-1.5">
        <button
          type="button"
          onClick={() => {
            setToken('')
            setError('')
            setUseBackupCode((v) => !v)
          }}
          className="font-mono text-[10.5px] tracking-[0.08em] text-accent-400 hover:text-accent-300"
        >
          {useBackupCode ? 'USE AUTHENTICATOR CODE INSTEAD' : 'USE A BACKUP CODE INSTEAD'}
        </button>
        <button type="button" onClick={onBack} className="font-mono text-[10.5px] tracking-[0.08em] text-ink-400 hover:text-ink-200">
          BACK TO SIGN IN
        </button>
      </div>
    </div>
  )
}
