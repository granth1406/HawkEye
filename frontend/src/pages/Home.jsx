import React from 'react'
import { Link } from 'react-router-dom'

/**
 * The landing page is one screen: the name, one line about what it does, and a
 * way in. Everything else lives behind the console.
 */
export default function Home() {
  return (
    <main className="min-h-screen bg-ink-950 text-ink-100 flex flex-col items-center justify-center px-6 relative overflow-hidden">
      {/* A single soft light source behind the wordmark. */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0"
        style={{
          background:
            'radial-gradient(60% 50% at 50% 38%, rgba(34,197,94,0.10) 0%, rgba(34,197,94,0.03) 45%, transparent 75%)',
        }}
      />

      <div className="relative flex flex-col items-center text-center">
        <div className="w-11 h-11 rounded-lg border border-line-strong bg-ink-900 flex items-center justify-center mb-7">
          <svg className="w-5 h-5 text-accent-500" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.7} aria-hidden="true">
            <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" strokeLinecap="round" strokeLinejoin="round" />
            <path d="M9.2 12.2l2 2 3.6-4" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </div>

        <h1 className="text-[40px] sm:text-[56px] leading-none font-semibold tracking-[-0.02em] text-white">
          HawkEye
        </h1>

        <p className="mt-5 max-w-[30ch] sm:max-w-none text-[14px] sm:text-[15px] leading-relaxed text-ink-300">
          See what a file, a link or a password is really doing, before it costs you.
        </p>

        <Link
          to="/login"
          className="btn-accent mt-10 px-8 py-3 font-mono text-[11px] uppercase tracking-[0.16em]"
        >
          Launch
          <svg className="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={2} aria-hidden="true">
            <path d="M5 12h13M13 6l6 6-6 6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </Link>
      </div>
    </main>
  )
}
