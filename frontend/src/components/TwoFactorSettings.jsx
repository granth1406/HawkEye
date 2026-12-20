import React, { useEffect, useState } from 'react'
import { LockIcon, CheckCircleIcon, ExclamationIcon, DownloadIcon, CopyIcon } from './Icons'
import TwoFactorSetup from './TwoFactorSetup'
import { API_BASE } from '../lib/api'

/**
 * The Two-factor card on the overview.
 *
 * Disabling and regenerating both need the password and a current code: holding
 * a session is not proof of holding the phone, and those two actions are exactly
 * what an attacker with a stolen session would reach for.
 */
export default function TwoFactorSettings({ token }) {
  const [status, setStatus] = useState({ twoFactorEnabled: false, backupCodesRemaining: 0, lockedUntil: null })
  const [loading, setLoading] = useState(true)
  const [showSetup, setShowSetup] = useState(false)
  const [message, setMessage] = useState(null)
  const [panel, setPanel] = useState(null) // 'disable' | 'regenerate'
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [useBackupCode, setUseBackupCode] = useState(false)
  const [busy, setBusy] = useState(false)
  const [newCodes, setNewCodes] = useState([])
  const [copied, setCopied] = useState(false)

  const flash = (text, type) => {
    setMessage({ text, type })
    setTimeout(() => setMessage(null), 6000)
  }

  const fetch2FAStatus = async () => {
    try {
      const response = await fetch(`${API_BASE}/2fa/status`, { headers: { Authorization: `Bearer ${token}` } })
      const data = await response.json()
      if (response.ok) setStatus(data)
    } catch (err) {
      console.error('Error fetching 2FA status:', err)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetch2FAStatus()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [token])

  const reset = () => {
    setPassword('')
    setCode('')
    setUseBackupCode(false)
    setPanel(null)
  }

  const submit = async (path) => {
    if (!password) {
      flash('Enter your password', 'error')
      return
    }
    if (!code.trim()) {
      flash('Enter the 6-digit code from your authenticator app', 'error')
      return
    }
    setBusy(true)
    try {
      const response = await fetch(`${API_BASE}${path}`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, token: code.trim(), useBackupCode }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'That did not work')

      if (path === '/2fa/disable') {
        flash('Two-factor is off. Your account now signs in with the password alone.', 'success')
        reset()
      } else {
        setNewCodes(data.backupCodes || [])
        flash('New backup codes issued. The old ones no longer work.', 'success')
        setPanel(null)
        setPassword('')
        setCode('')
      }
      fetch2FAStatus()
    } catch (err) {
      flash(err.message, 'error')
    } finally {
      setBusy(false)
    }
  }

  const copyCodes = async () => {
    try {
      await navigator.clipboard.writeText(newCodes.join('\n'))
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch (e) {
      flash('Could not copy. Select the codes and copy them by hand.', 'error')
    }
  }

  const downloadCodes = () => {
    const blob = new Blob([`HawkEye 2FA backup codes\n\n${newCodes.join('\n')}\n`], { type: 'text/plain' })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'hawkeye-backup-codes.txt'
    a.click()
    window.URL.revokeObjectURL(url)
  }

  if (loading) {
    return (
      <div className="panel-sunken p-4 flex items-center justify-center" role="status" aria-live="polite">
        <div className="animate-spin rounded-full h-5 w-5 border-t-2 border-b-2 border-accent-500" aria-hidden="true" />
        <span className="sr-only">Loading two-factor status</span>
      </div>
    )
  }

  const locked = status.lockedUntil && new Date(status.lockedUntil).getTime() > Date.now()

  return (
    <div className="space-y-3">
      <TwoFactorSetup
        isOpen={showSetup}
        onClose={() => {
          setShowSetup(false)
          fetch2FAStatus()
        }}
        token={token}
      />

      {message && (
        <div
          className={`p-2.5 rounded-md font-mono text-[11px] border ${
            message.type === 'success'
              ? 'bg-accent-500/10 text-accent-300 border-accent-600/40'
              : 'bg-red-500/10 text-red-200 border-red-500/40'
          }`}
          role={message.type === 'error' ? 'alert' : 'status'}
        >
          {message.text}
        </div>
      )}

      <div className="panel-sunken p-4">
        <div className="flex items-start justify-between gap-4 mb-3">
          <div className="flex items-start gap-3">
            <div className="bg-accent-500/10 border border-accent-600/30 p-2 rounded-md">
              <LockIcon className="w-4 h-4 text-accent-400" aria-hidden="true" />
            </div>
            <div>
              <h3 className="text-[13px] font-semibold text-ink-100">Two-factor authentication</h3>
              <p className="text-[11.5px] text-ink-400 mt-0.5">A code from your phone on top of the password</p>
            </div>
          </div>
          <span className={status.twoFactorEnabled ? 'pill pill-safe' : 'pill pill-unknown'}>
            {status.twoFactorEnabled ? 'enabled' : 'off'}
          </span>
        </div>

        {status.twoFactorEnabled ? (
          <div className="space-y-3">
            <p className="border border-accent-600/30 bg-accent-500/5 rounded-md p-3 text-[11.5px] text-accent-200">
              Signing in needs the password and a code from your authenticator app.
            </p>

            {locked && (
              <div className="flex gap-2 rounded-md border border-yellow-400/40 bg-yellow-400/10 p-2.5" role="status">
                <ExclamationIcon className="w-4 h-4 text-yellow-300 shrink-0 mt-0.5" aria-hidden="true" />
                <p className="text-[11px] text-yellow-100">
                  The sign-in challenge is locked until {new Date(status.lockedUntil).toLocaleTimeString()} after too many wrong codes.
                </p>
              </div>
            )}

            <div className="bg-ink-950 border border-line rounded-md p-3">
              <p className="label-mono mb-1">Backup codes remaining</p>
              <div className="flex items-center gap-4">
                <p className="num text-[22px] font-semibold text-accent-400">{status.backupCodesRemaining}</p>
                <p className="text-[11.5px] text-ink-400">
                  {status.backupCodesRemaining > 2
                    ? 'Enough to get back in if you lose the phone'
                    : status.backupCodesRemaining > 0
                    ? 'Getting low, regenerate them'
                    : 'None left, regenerate them now'}
                </p>
              </div>
            </div>

            {newCodes.length > 0 && (
              <div className="panel-sunken p-3 space-y-2">
                <p className="label-mono">New backup codes</p>
                <div className="grid grid-cols-2 gap-1.5 max-h-40 overflow-y-auto">
                  {newCodes.map((c) => (
                    <span key={c} className="font-mono text-[11px] text-ink-100 text-center py-1 rounded bg-ink-950/60">{c}</span>
                  ))}
                </div>
                <div className="flex gap-2">
                  <button type="button" onClick={copyCodes} className="btn-ghost flex-1 py-1.5 font-mono text-[10px] tracking-[0.08em] flex items-center justify-center gap-1.5">
                    <CopyIcon className="w-3 h-3" aria-hidden="true" /> {copied ? 'COPIED' : 'COPY'}
                  </button>
                  <button type="button" onClick={downloadCodes} className="btn-ghost flex-1 py-1.5 font-mono text-[10px] tracking-[0.08em] flex items-center justify-center gap-1.5">
                    <DownloadIcon className="w-3 h-3" aria-hidden="true" /> DOWNLOAD
                  </button>
                  <button type="button" onClick={() => setNewCodes([])} className="btn-ghost px-3 py-1.5 font-mono text-[10px] tracking-[0.08em]">
                    DONE
                  </button>
                </div>
              </div>
            )}

            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => {
                  setPanel(panel === 'regenerate' ? null : 'regenerate')
                  setPassword('')
                  setCode('')
                }}
                className="btn-ghost flex-1 py-1.5 font-mono text-[10.5px] tracking-[0.1em]"
              >
                REGENERATE CODES
              </button>
              <button
                type="button"
                onClick={() => {
                  setPanel(panel === 'disable' ? null : 'disable')
                  setPassword('')
                  setCode('')
                }}
                className="btn-ghost flex-1 py-1.5 font-mono text-[10.5px] tracking-[0.1em]"
              >
                {panel === 'disable' ? 'CANCEL' : 'DISABLE 2FA'}
              </button>
            </div>

            {panel && (
              <div className="bg-ink-950 border border-line rounded-md p-3 space-y-2">
                <p className="label-mono">
                  {panel === 'disable' ? 'Password and code to disable' : 'Password and code to regenerate'}
                </p>
                <input
                  type="password"
                  placeholder="Account password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-label="Account password"
                  className="field w-full px-3 py-1.5 font-mono text-[12px]"
                />
                <input
                  type="text"
                  placeholder={useBackupCode ? 'Backup code' : '6-digit code'}
                  value={code}
                  onChange={(e) => setCode(useBackupCode ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, ''))}
                  aria-label={useBackupCode ? 'Backup code' : 'Six digit code from the authenticator app'}
                  className="field w-full px-3 py-1.5 font-mono text-[12px] text-center tracking-[0.2em]"
                />
                <button
                  type="button"
                  onClick={() => setUseBackupCode((v) => !v)}
                  className="font-mono text-[10px] tracking-[0.08em] text-accent-400 hover:text-accent-300"
                >
                  {useBackupCode ? 'USE AUTHENTICATOR CODE' : 'USE A BACKUP CODE'}
                </button>
                <button
                  type="button"
                  onClick={() => submit(panel === 'disable' ? '/2fa/disable' : '/2fa/regenerate-codes')}
                  disabled={busy || !password || !code.trim()}
                  className={`${panel === 'disable' ? 'btn-danger' : 'btn-accent'} w-full py-1.5 font-mono text-[10.5px] tracking-[0.1em]`}
                >
                  {busy ? 'WORKING…' : panel === 'disable' ? 'CONFIRM DISABLE' : 'CONFIRM REGENERATE'}
                </button>
              </div>
            )}
          </div>
        ) : (
          <div className="space-y-3">
            <p className="text-[11.5px] text-ink-300">
              Add a code from your phone on top of your password. You will need Google Authenticator, Microsoft
              Authenticator, 1Password or Authy.
            </p>
            <button type="button" onClick={() => setShowSetup(true)} className="btn-accent w-full py-2 font-mono text-[11px] tracking-[0.12em]">
              ENABLE 2FA →
            </button>
          </div>
        )}
      </div>
    </div>
  )
}
