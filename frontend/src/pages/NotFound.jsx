import React from 'react'
import { Link, useLocation } from 'react-router-dom'
import AppShell from '../components/AppShell'

/**
 * Catch-all route. Before this existed, an unknown URL rendered nothing at
 * all: a blank page with no message and no way back.
 */
export default function NotFound() {
  const { pathname } = useLocation()
  const user = typeof localStorage !== 'undefined' ? localStorage.getItem('hawkeye_user') : null

  return (
    <AppShell user={user} crumb="console / not found">
      <div className="max-w-xl">
        <div className="panel p-6">
          <p className="label-mono text-ink-400">Error 404</p>
          <h1 className="mt-2 text-2xl font-semibold text-ink-100">This page does not exist</h1>
          <p className="mt-3 text-sm text-ink-300">
            Nothing is served at <span className="font-mono text-ink-100">{pathname}</span>. Check the
            address, or head back to the console.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <Link to="/dashboard" className="btn-accent">
              Back to console
            </Link>
            <Link to="/" className="btn-ghost">
              Home
            </Link>
          </div>
        </div>
      </div>
    </AppShell>
  )
}
