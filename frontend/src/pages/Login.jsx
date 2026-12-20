import React from 'react'
import { Link, Navigate, useNavigate } from 'react-router-dom'
import AuthForm from '../components/AuthForm'

/**
 * The only way into the app. Login and Signup are tabs on one screen; a
 * successful sign-in goes to the console, a fresh signup goes through email
 * verification first.
 */
export default function Login() {
  const navigate = useNavigate()

  // Signed in already: go straight to the console, decided on the first render
  // so the form never flashes.
  let hasSession = false
  try {
    hasSession = Boolean(localStorage.getItem('hawkeye_token'))
  } catch (e) {
    hasSession = false
  }
  if (hasSession) return <Navigate to="/dashboard" replace />

  return (
    <main className="min-h-screen bg-ink-950 text-ink-100 flex flex-col">
      <header className="px-6 py-5">
        <Link to="/" className="inline-flex items-center gap-2 group" aria-label="HawkEye home">
          <span className="w-7 h-7 rounded-md border border-line-strong bg-ink-900 flex items-center justify-center">
            <svg className="w-3.5 h-3.5 text-accent-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} aria-hidden="true">
              <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </span>
          <span className="font-mono text-[11px] uppercase tracking-[0.16em] text-ink-300 group-hover:text-ink-100">HawkEye</span>
        </Link>
      </header>

      <div className="flex-1 flex items-start sm:items-center justify-center px-5 pb-16">
        <div className="w-full max-w-[400px]">
          <div className="panel p-6">
            <p className="label-mono">Console access</p>
            <h1 className="mt-2 text-[19px] font-semibold text-white leading-tight">Sign in to HawkEye</h1>
            <p className="mt-1 text-[12px] text-ink-400">One account for the scanners, the verdicts and the feeds.</p>
            <div className="mt-5">
              <AuthForm
                onSuccess={() => navigate('/dashboard', { replace: true })}
                onNeedsVerification={(email) => navigate(`/verify-email?email=${encodeURIComponent(email || '')}`)}
              />
            </div>
          </div>
          <p className="mt-4 text-center font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">
            <Link to="/" className="hover:text-ink-300">← back</Link>
          </p>
        </div>
      </div>
    </main>
  )
}
