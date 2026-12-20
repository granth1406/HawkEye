import React, { useEffect, useRef, useState } from 'react'
import { API_BASE, withSession } from '../lib/api'

const CODE_LENGTH = 6
const IS_MOCK = import.meta.env.VITE_MOCK_API === 'true'

/**
 * Six-digit email verification. One box per digit, auto-advance, backspace goes
 * back, and pasting a full code fills every box.
 *
 * Every message on this screen comes from the API's own error code, so the text
 * cannot drift from what the server actually did.
 */
export default function EmailVerify({ email, initialCooldown = 60, onVerified, onBack }) {
  const [digits, setDigits] = useState(Array(CODE_LENGTH).fill(''))
  const [status, setStatus] = useState('idle') // idle | checking | success | error
  const [message, setMessage] = useState(null)
  const [cooldown, setCooldown] = useState(initialCooldown)
  const [resending, setResending] = useState(false)
  const inputs = useRef([])

  const code = digits.join('')
  const complete = code.length === CODE_LENGTH && digits.every((d) => d !== '')

  useEffect(() => {
    if (cooldown <= 0) return
    const id = setInterval(() => setCooldown((c) => (c > 0 ? c - 1 : 0)), 1000)
    return () => clearInterval(id)
  }, [cooldown])

  useEffect(() => {
    if (inputs.current[0]) inputs.current[0].focus()
  }, [])

  const setDigit = (index, value) => {
    const clean = value.replace(/\D/g, '')
    setDigits((prev) => {
      const next = [...prev]
      next[index] = clean.slice(-1)
      return next
    })
    if (clean && index < CODE_LENGTH - 1) inputs.current[index + 1]?.focus()
  }

  const handleKeyDown = (index, event) => {
    if (event.key === 'Backspace') {
      event.preventDefault()
      setDigits((prev) => {
        const next = [...prev]
        if (next[index]) next[index] = ''
        else if (index > 0) {
          next[index - 1] = ''
          inputs.current[index - 1]?.focus()
        }
        return next
      })
    } else if (event.key === 'ArrowLeft' && index > 0) {
      inputs.current[index - 1]?.focus()
    } else if (event.key === 'ArrowRight' && index < CODE_LENGTH - 1) {
      inputs.current[index + 1]?.focus()
    }
  }

  const handlePaste = (event) => {
    const text = (event.clipboardData || window.clipboardData).getData('text')
    const clean = text.replace(/\D/g, '').slice(0, CODE_LENGTH)
    if (!clean) return
    event.preventDefault()
    const next = Array(CODE_LENGTH).fill('')
    clean.split('').forEach((d, i) => {
      next[i] = d
    })
    setDigits(next)
    inputs.current[Math.min(clean.length, CODE_LENGTH - 1)]?.focus()
  }

  const submit = async (event) => {
    if (event) event.preventDefault()
    if (!complete || status === 'checking') return

    setStatus('checking')
    setMessage(null)
    try {
      const res = await fetch(`${API_BASE}/auth/verify-email`, withSession({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, code }),
      }))
      const data = await res.json().catch(() => ({}))

      if (res.ok && data.verified) {
        setStatus('success')
        setMessage({ text: 'Email verified. Signing you in…', tone: 'ok' })
        if (onVerified) onVerified(data.user)
        return
      }

      setStatus('error')
      if (data.code === 'EMAIL_ALREADY_VERIFIED') {
        // The address was verified already, and this endpoint deliberately does
        // not sign anyone in from here: a code screen must not become a way
        // past the password and the second factor.
        setMessage({ text: 'This address is already verified. Sign in instead.', tone: 'info' })
        if (onBack) onBack()
        return
      }
      if (data.code === 'OTP_EXPIRED') {
        setMessage({ text: 'That code has expired. Send a new one.', tone: 'error' })
      } else if (data.code === 'OTP_LOCKED') {
        setMessage({ text: 'Too many wrong codes. Send a new one to try again.', tone: 'error' })
      } else if (data.code === 'OTP_MISSING') {
        setMessage({ text: 'No code is pending for this account. Send a new one.', tone: 'error' })
      } else if (data.code === 'OTP_INVALID') {
        setMessage({
          text: data.attemptsRemaining !== undefined
            ? `Wrong code. ${data.attemptsRemaining} attempt${data.attemptsRemaining === 1 ? '' : 's'} left.`
            : 'Wrong code. Try again.',
          tone: 'error',
        })
      } else {
        setMessage({ text: data.error || 'Could not verify that code.', tone: 'error' })
      }
      setDigits(Array(CODE_LENGTH).fill(''))
      inputs.current[0]?.focus()
    } catch (err) {
      setStatus('error')
      setMessage({ text: `Error: ${err.message}`, tone: 'error' })
    }
  }

  const resend = async () => {
    if (resending || cooldown > 0) return
    setResending(true)
    setMessage(null)
    try {
      const res = await fetch(`${API_BASE}/auth/resend-otp`, withSession({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email }),
      }))
      const data = await res.json().catch(() => ({}))
      if (res.ok) {
        setCooldown(data.retryAfterSeconds || 60)
        setMessage({ text: 'A new code is on its way.', tone: 'ok' })
      } else if (data.code === 'OTP_COOLDOWN') {
        setCooldown(data.retryAfterSeconds || 60)
        setMessage({ text: data.error || 'Wait a moment before asking again.', tone: 'info' })
      } else {
        setMessage({ text: data.error || 'Could not send a new code.', tone: 'error' })
      }
    } catch (err) {
      setMessage({ text: `Error: ${err.message}`, tone: 'error' })
    } finally {
      setResending(false)
    }
  }

  const tone =
    message && message.tone === 'error'
      ? 'text-red-300 border-red-500/40 bg-red-500/10'
      : message && message.tone === 'ok'
      ? 'text-accent-300 border-accent-600/40 bg-accent-500/10'
      : 'text-ink-200 border-line-strong bg-ink-800'

  return (
    <div className="w-full">
      <p className="label-mono text-ink-400">Email verification</p>
      <h2 className="mt-1 text-lg font-semibold text-ink-100">Enter the code we sent</h2>
      <p className="mt-1 text-sm text-ink-300">
        Six digits, sent to <span className="font-mono text-ink-100">{email}</span>. It expires in 10 minutes.
      </p>

      {IS_MOCK && (
        <p className="mt-3 rounded-md border border-accent-600/40 bg-accent-500/10 px-3 py-2 font-mono text-[11px] text-accent-300">
          Preview build: the code is 123456
        </p>
      )}

      <form onSubmit={submit} className="mt-4">
        <div className="flex items-center gap-2" onPaste={handlePaste}>
          {digits.map((digit, index) => (
            <input
              key={index}
              ref={(el) => (inputs.current[index] = el)}
              value={digit}
              onChange={(e) => setDigit(index, e.target.value)}
              onKeyDown={(e) => handleKeyDown(index, e)}
              onPaste={handlePaste}
              inputMode="numeric"
              autoComplete={index === 0 ? 'one-time-code' : 'off'}
              aria-label={`Digit ${index + 1} of ${CODE_LENGTH}`}
              maxLength={1}
              className="w-11 h-12 text-center font-mono text-xl text-ink-100 bg-ink-850 border border-line-strong rounded-md
                         focus:outline-none focus:border-accent-500 focus:ring-2 focus:ring-accent-500/30"
            />
          ))}
        </div>

        {message && (
          <p role="alert" className={`mt-3 rounded-md border px-3 py-2 font-mono text-[11.5px] ${tone}`}>
            {message.text}
          </p>
        )}

        <button
          type="submit"
          disabled={!complete || status === 'checking' || status === 'success'}
          className="btn-accent mt-4 w-full py-2 font-mono text-[11px] tracking-[0.12em]"
        >
          {status === 'checking' ? 'VERIFYING…' : status === 'success' ? 'VERIFIED' : 'VERIFY EMAIL'}
        </button>
      </form>

      <div className="mt-4 flex items-center justify-between gap-3">
        <button
          type="button"
          onClick={resend}
          disabled={cooldown > 0 || resending}
          className="btn-ghost px-3 py-1.5 font-mono text-[11px] tracking-[0.08em] disabled:opacity-40"
        >
          {resending ? 'SENDING…' : cooldown > 0 ? `RESEND IN ${cooldown}s` : 'RESEND CODE'}
        </button>
        {onBack && (
          <button type="button" onClick={onBack} className="text-[11.5px] text-ink-300 hover:text-ink-100">
            Back to sign in
          </button>
        )}
      </div>
    </div>
  )
}
