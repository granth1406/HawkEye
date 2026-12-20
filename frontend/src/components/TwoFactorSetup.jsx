import React, { useEffect, useRef, useState } from 'react'
import { LockIcon, CheckCircleIcon, ExclamationIcon, DownloadIcon, CopyIcon } from './Icons'
import { API_BASE } from '../lib/api'

/**
 * Enrolment, in three steps: get the key, prove the app works, save the codes.
 *
 * The QR is not the only way in. The otpauth:// URI and the base32 key are shown
 * underneath it, because a phone camera that will not focus should not be the
 * end of the setup - and that key is the only chance the user gets to write it
 * down.
 */
export default function TwoFactorSetup({ isOpen, onClose, token, onNotNow = null, notNowLabel = 'CANCEL', subtitle = null }) {
  const [step, setStep] = useState(1)
  const [qrCode, setQrCode] = useState(null)
  const [secret, setSecret] = useState('')
  const [otpauthUrl, setOtpauthUrl] = useState('')
  const [account, setAccount] = useState('')
  const [backupCodes, setBackupCodes] = useState([])
  const [verificationCode, setVerificationCode] = useState('')
  const [showKey, setShowKey] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [copied, setCopied] = useState('')
  const dialogRef = useRef(null)

  useEffect(() => {
    if (!isOpen) return undefined
    const onKey = (e) => {
      if (e.key === 'Escape') onClose()
    }
    document.addEventListener('keydown', onKey)
    dialogRef.current?.focus()
    return () => document.removeEventListener('keydown', onKey)
  }, [isOpen, onClose])

  // Every opening starts clean: a stale code from the previous attempt would be
  // checked against a secret that no longer exists.
  useEffect(() => {
    if (!isOpen) {
      setStep(1)
      setQrCode(null)
      setSecret('')
      setOtpauthUrl('')
      setBackupCodes([])
      setVerificationCode('')
      setShowKey(false)
      setError('')
      setCopied('')
    }
  }, [isOpen])

  const copy = async (text, label) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(label)
      setTimeout(() => setCopied(''), 2000)
    } catch (e) {
      setError('Could not copy. Select the text and copy it by hand.')
    }
  }

  const initiate2FA = async () => {
    setLoading(true)
    setError('')
    try {
      const response = await fetch(`${API_BASE}/2fa/initiate`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Could not start the setup')
      setQrCode(data.qrCode)
      setSecret(data.secret || '')
      setOtpauthUrl(data.otpauthUrl || '')
      setAccount(data.account || '')
      setBackupCodes(data.backupCodes || [])
      setStep(2)
    } catch (err) {
      setError(err.message || 'Failed to initiate 2FA')
    } finally {
      setLoading(false)
    }
  }

  const verify2FA = async () => {
    if (!verificationCode.trim()) {
      setError('Enter the 6-digit code from your authenticator')
      return
    }
    setLoading(true)
    setError('')
    try {
      const response = await fetch(`${API_BASE}/2fa/verify`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: verificationCode }),
      })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || 'Could not verify that code')
      if (Array.isArray(data.backupCodes) && data.backupCodes.length) setBackupCodes(data.backupCodes)
      setStep(3)
    } catch (err) {
      setError(err.message || 'Failed to verify 2FA')
    } finally {
      setLoading(false)
    }
  }

  const downloadBackupCodes = () => {
    const content = `HawkEye 2FA backup codes\n\nEach code works once. Keep them somewhere that is not this device.\n\n${backupCodes.join('\n')}\n`
    const blob = new Blob([content], { type: 'text/plain' })
    const url = window.URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = 'hawkeye-backup-codes.txt'
    a.click()
    window.URL.revokeObjectURL(url)
  }

  if (!isOpen) return null

  return (
    <div className="fixed inset-0 bg-ink-950/80 backdrop-blur-sm flex items-center justify-center z-50 p-4">
      <div
        ref={dialogRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-labelledby="twofa-setup-title"
        className="panel w-full max-w-lg max-h-[90vh] overflow-y-auto focus:outline-none"
      >
        <div className="panel-head">
          <h2 id="twofa-setup-title" className="panel-title flex items-center gap-2">
            <LockIcon className="w-4 h-4 text-accent-400" aria-hidden="true" />
            Enable two-factor
          </h2>
          <span className="panel-meta">{step === 1 ? 'step 1 of 3' : step === 2 ? 'step 2 of 3' : 'step 3 of 3'}</span>
        </div>

        <div className="p-4 space-y-3">
          {subtitle && <p className="text-[11.5px] text-ink-400 -mt-1">{subtitle}</p>}
          {error && (
            <div className="flex gap-2 rounded-md border border-red-500/40 bg-red-500/10 p-2.5" role="alert">
              <ExclamationIcon className="w-4 h-4 text-red-300 shrink-0 mt-0.5" aria-hidden="true" />
              <p className="text-[11.5px] text-red-200">{error}</p>
            </div>
          )}

          {step === 1 && (
            <>
              <p className="text-[12px] text-ink-300">
                You will need an authenticator app: Google Authenticator, Microsoft Authenticator, 1Password or Authy.
                HawkEye will show a QR code, then ask for the 6-digit code the app produces.
              </p>
              <button type="button" onClick={initiate2FA} disabled={loading} className="btn-accent w-full py-2 font-mono text-[11px] tracking-[0.1em]">
                {loading ? 'GENERATING…' : 'GENERATE QR CODE →'}
              </button>
            </>
          )}

          {step === 2 && qrCode && (
            <>
              <p className="label-mono">1. Scan this with the app</p>
              <div className="bg-white p-3 rounded-md flex justify-center">
                <img src={qrCode} alt="Two-factor QR code for this account" className="w-[200px] h-[200px]" />
              </div>

              <button type="button" onClick={() => setShowKey((v) => !v)} className="btn-ghost w-full py-1.5 font-mono text-[10.5px] tracking-[0.1em]">
                {showKey ? 'HIDE KEY' : "CAN'T SCAN? SHOW THE KEY"}
              </button>

              {showKey && (
                <div className="panel-sunken p-3 space-y-2">
                  <p className="label-mono">Key (type it into the app)</p>
                  <p className="font-mono text-[12px] text-ink-100 break-all select-all">{secret}</p>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={() => copy(secret, 'key')} className="btn-ghost px-2 py-1 font-mono text-[10px] tracking-[0.08em] flex items-center gap-1.5">
                      <CopyIcon className="w-3 h-3" aria-hidden="true" /> {copied === 'key' ? 'COPIED' : 'COPY KEY'}
                    </button>
                    <button type="button" onClick={() => copy(otpauthUrl, 'uri')} className="btn-ghost px-2 py-1 font-mono text-[10px] tracking-[0.08em]">
                      {copied === 'uri' ? 'COPIED' : 'COPY SETUP LINK'}
                    </button>
                  </div>
                  <p className="text-[10.5px] text-ink-500">
                    {account || 'This account'} · issuer HawkEye Security · 6 digits · 30 seconds. This key is shown once.
                  </p>
                </div>
              )}

              <p className="label-mono pt-1">2. Enter the 6-digit code</p>
              <input
                type="text"
                inputMode="numeric"
                maxLength={6}
                placeholder="000000"
                value={verificationCode}
                onChange={(e) => setVerificationCode(e.target.value.replace(/\D/g, ''))}
                aria-label="Six digit code from the authenticator app"
                className="field w-full px-3 py-2 text-center font-mono text-[20px] tracking-[0.3em]"
              />
              <button
                type="button"
                onClick={verify2FA}
                disabled={loading || verificationCode.length !== 6}
                className="btn-accent w-full py-2 font-mono text-[11px] tracking-[0.1em]"
              >
                {loading ? 'VERIFYING…' : 'VERIFY AND ENABLE'}
              </button>
              <p className="text-[10.5px] text-ink-500">Codes change every 30 seconds. If this one is refused, wait for the next.</p>
            </>
          )}

          {step === 3 && (
            <>
              <div className="flex gap-2 rounded-md border border-yellow-400/40 bg-yellow-400/10 p-2.5">
                <ExclamationIcon className="w-4 h-4 text-yellow-300 shrink-0 mt-0.5" aria-hidden="true" />
                <p className="text-[11.5px] text-yellow-100">
                  Save these now. Each code works once, and they are the only way in if you lose the phone.
                </p>
              </div>
              <div className="panel-sunken p-3 grid grid-cols-2 gap-1.5 max-h-48 overflow-y-auto">
                {backupCodes.map((code) => (
                  <span key={code} className="font-mono text-[11.5px] text-ink-100 text-center py-1 rounded bg-ink-950/60">
                    {code}
                  </span>
                ))}
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="button" onClick={() => copy(backupCodes.join('\n'), 'codes')} className="btn-ghost flex-1 py-1.5 font-mono text-[10.5px] tracking-[0.1em] flex items-center justify-center gap-1.5">
                  <CopyIcon className="w-3 h-3" aria-hidden="true" /> {copied === 'codes' ? 'COPIED' : 'COPY CODES'}
                </button>
                <button type="button" onClick={downloadBackupCodes} className="btn-ghost flex-1 py-1.5 font-mono text-[10.5px] tracking-[0.1em] flex items-center justify-center gap-1.5">
                  <DownloadIcon className="w-3 h-3" aria-hidden="true" /> DOWNLOAD
                </button>
              </div>
              <button type="button" onClick={onClose} className="btn-accent w-full py-2 font-mono text-[11px] tracking-[0.1em] flex items-center justify-center gap-2">
                <CheckCircleIcon className="w-3.5 h-3.5" aria-hidden="true" /> I HAVE SAVED THEM
              </button>
            </>
          )}

          {step !== 3 && (
            <div className="flex items-center justify-center gap-4">
              {onNotNow && (
                <button type="button" onClick={onNotNow} className="font-mono text-[11px] text-ink-300 hover:text-ink-100">
                  {notNowLabel}
                </button>
              )}
              <button type="button" onClick={onClose} className="font-mono text-[11px] text-ink-400 hover:text-ink-200">
                CLOSE
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
