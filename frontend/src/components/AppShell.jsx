import React, { useEffect, useRef, useState } from 'react'
import { API_BASE } from '../lib/api'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import SecurityDialog from './SecurityDialog'

/* Inline console icons: 16px stroke set, single weight. */
const Icon = ({ path, className = 'w-4 h-4' }) => (
  <svg className={className} fill="none" stroke="currentColor" strokeWidth={1.6} viewBox="0 0 24 24" aria-hidden="true">
    <path strokeLinecap="round" strokeLinejoin="round" d={path} />
  </svg>
)

const icons = {
  overview: 'M4 5h6v6H4zM14 5h6v4h-6zM4 15h6v4H4zM14 13h6v6h-6z',
  globe: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c2.5 2.4 3.8 5.5 3.8 9s-1.3 6.6-3.8 9c-2.5-2.4-3.8-5.5-3.8-9S9.5 5.4 12 3z',
  file: 'M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5zM14 3v5h5',
  key: 'M15 7a4 4 0 11-3.4 6.1L9 15.7V18H6v-3l5.9-5.9A4 4 0 0115 7z',
  mail: 'M3 6h18v12H3zM3 7l9 6 9-6',
  clock: 'M12 7v5l3 2M12 3a9 9 0 100 18 9 9 0 000-18z',
  shield: 'M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z',
  search: 'M11 4a7 7 0 100 14 7 7 0 000-14zM20 20l-4.2-4.2',
  logout: 'M15 4h3a2 2 0 012 2v12a2 2 0 01-2 2h-3M10 16l-4-4 4-4M6 12h11',
  menu: 'M4 7h16M4 12h16M4 17h16',
}

// Scanning happens in the console tabs on the overview, so the rail has one
// workspace entry instead of one per scanner.
const WORKSPACE_NAV = [
  { label: 'Overview', to: '/dashboard', icon: 'overview', match: (p) => p === '/dashboard' },
  { label: 'Threat News', to: '/threat-news', icon: 'mail', match: (p) => p === '/threat-news' },
]

// Two-factor is not a destination: it is offered after sign-in and managed from
// the avatar menu, so the rail carries no entry for it.
const ACCOUNT_NAV = [
  { label: 'Scan History', to: '/dashboard#scan-history', icon: 'clock', hash: '#scan-history' },
]

/**
 * Operator shell: fixed left rail, top bar, and the page body.
 *
 * Every value rendered here comes from the app itself: the signed-in user
 * from localStorage, the live scan total passed in by the page, and the
 * reachability of the backend as reported by the page's own API call.
 */
export default function AppShell({
  user = null,
  crumb = 'console',
  children,
  backendOnline = null,
  historyCount = null,
  token = null,
  searchValue = '',
  onSearch = null,
  onLogout = null,
}) {
  const location = useLocation()
  const navigate = useNavigate()
  const [menuOpen, setMenuOpen] = useState(false)
  const [securityOpen, setSecurityOpen] = useState(false)
  const [railOpen, setRailOpen] = useState(false)
  // Pages that already call the API pass their own status; the rest get one
  // lightweight probe so the chip never claims a state it has not seen.
  const [probedOnline, setProbedOnline] = useState(null)
  const menuRef = useRef(null)
  const searchRef = useRef(null)

  useEffect(() => {
    if (backendOnline !== null && backendOnline !== undefined) return
    const token = localStorage.getItem('hawkeye_token')
    if (!token) return
    let cancelled = false
    fetch(`${API_BASE}/auth/stats`, { headers: { Authorization: `Bearer ${token}` } })
      .then((res) => {
        if (!cancelled) setProbedOnline(res.ok)
      })
      .catch(() => {
        if (!cancelled) setProbedOnline(false)
      })
    return () => {
      cancelled = true
    }
  }, [backendOnline])

  useEffect(() => {
    const onDown = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) setMenuOpen(false)
    }
    const onKey = (e) => {
      if (e.key === 'Escape') {
        setMenuOpen(false)
        setRailOpen(false)
      }
      // ⌘K / Ctrl+K focuses the target filter, as the hint in the field says.
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k' && searchRef.current) {
        e.preventDefault()
        searchRef.current.focus()
      }
    }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => {
      document.removeEventListener('mousedown', onDown)
      document.removeEventListener('keydown', onKey)
    }
  }, [])

  const handleLogout = () => {
    setMenuOpen(false)
    localStorage.removeItem('hawkeye_token')
    localStorage.removeItem('hawkeye_user')
    if (onLogout) onLogout()
    navigate('/')
  }

  const isActive = (item) => {
    if (item.match) return item.match(location.pathname)
    if (item.hash) return location.pathname === '/dashboard' && location.hash === item.hash
    return location.pathname === item.to
  }

  const online = backendOnline !== null && backendOnline !== undefined ? backendOnline : probedOnline
  // With no session there is nothing to probe, so say that instead of claiming a
  // check that is never going to finish.
  const signedOut = !user && typeof localStorage !== 'undefined' && !localStorage.getItem('hawkeye_token')
  const statusLabel = signedOut ? 'signed out' : online === false ? 'offline' : online ? 'apis online' : 'checking'
  const initials = (user || '?').trim().charAt(0).toUpperCase()

  return (
    <div className="min-h-screen bg-ink-950 text-ink-100">
      {/* Left rail */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-[212px] bg-ink-900 border-r border-line flex flex-col
                    transition-transform lg:translate-x-0 ${railOpen ? 'translate-x-0' : '-translate-x-full'}`}
        aria-label="Workspace navigation"
      >
        <div className="h-12 flex items-center gap-2 px-4 border-b border-line">
          <svg className="w-[18px] h-[18px] text-accent-500" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M2 6l10 5 10-5M12 11v9M5 9.5v5.2c0 1.9 3.1 3.3 7 3.3s7-1.4 7-3.3V9.5" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          <span className="font-mono text-[13px] font-bold tracking-[0.18em] text-white">HAWKEYE</span>
          <span className="ml-auto font-mono text-[9.5px] text-ink-400 border border-line-strong rounded px-1 py-[1px]">
            v1.0.0
          </span>
        </div>

        <nav className="flex-1 overflow-y-auto pb-4">
          <p className="nav-group-label">Workspace</p>
          <ul className="px-2 space-y-[2px]">
            {WORKSPACE_NAV.map((item) => {
              const active = isActive(item)
              return (
                <li key={item.label}>
                  <Link
                    to={item.to}
                    onClick={() => setRailOpen(false)}
                    aria-current={active ? 'page' : undefined}
                    className={`nav-item ${active ? 'nav-item-active' : ''}`}
                  >
                    {active && <span className="absolute left-0 top-1.5 bottom-1.5 w-[2px] bg-accent-500 rounded-full" />}
                    <Icon path={icons[item.icon]} className={`w-[15px] h-[15px] ${active ? 'text-accent-500' : 'text-ink-400'}`} />
                    <span className="truncate">{item.label}</span>
                  </Link>
                </li>
              )
            })}
          </ul>

          <p className="nav-group-label">Account</p>
          <ul className="px-2 space-y-[2px]">
            {ACCOUNT_NAV.map((item) => {
              const active = isActive(item)
              return (
                <li key={item.label}>
                  <Link
                    to={item.to}
                    onClick={() => setRailOpen(false)}
                    className={`nav-item ${active ? 'nav-item-active' : ''}`}
                  >
                    <Icon path={icons[item.icon]} className={`w-[15px] h-[15px] ${active ? 'text-accent-500' : 'text-ink-400'}`} />
                    <span className="truncate">{item.label}</span>
                    {item.label === 'Scan History' && historyCount !== null && (
                      <span className="ml-auto font-mono text-[10px] text-ink-300">{historyCount}</span>
                    )}
                  </Link>
                </li>
              )
            })}
          </ul>
        </nav>

        <div className="border-t border-line px-3 py-3 space-y-2">
          <div className="flex items-center gap-2">
            <span className={`dot ${online === false ? 'bg-red-400' : online ? 'bg-accent-500' : 'bg-ink-500'}`} />
            <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-300">
              {signedOut ? 'Not signed in' : online === false ? 'Backend offline' : online ? 'Backend online' : 'Checking backend'}
            </span>
          </div>
          <div className="space-y-1 pt-1">
            <p className="font-mono text-[9px] uppercase tracking-[0.14em] text-ink-500">Sources</p>
            {['VirusTotal', 'Safe Browsing', 'Pwned Passwords'].map((s) => (
              <p key={s} className="font-mono text-[10px] text-ink-400 flex items-center gap-2">
                <span className="dot bg-ink-500" />
                {s}
              </p>
            ))}
          </div>
        </div>
      </aside>

      {railOpen && (
        <div className="fixed inset-0 z-30 bg-black/60 lg:hidden" onClick={() => setRailOpen(false)} aria-hidden="true" />
      )}

      {/* Content column */}
      <div className="lg:ml-[212px] flex flex-col min-h-screen">
        <header className="sticky top-0 z-20 h-12 flex items-center gap-3 px-4 border-b border-line bg-ink-950/95 backdrop-blur">
          <button
            onClick={() => setRailOpen(true)}
            className="lg:hidden text-ink-300 hover:text-white"
            aria-label="Open navigation"
          >
            <Icon path={icons.menu} className="w-5 h-5" />
          </button>

          <p className="font-mono text-[11px] tracking-[0.08em] text-ink-400 truncate">
            {crumb}
          </p>

          <div className="ml-auto flex items-center gap-2.5">
            {onSearch && (
              <div className="relative hidden md:block">
                <Icon path={icons.search} className="w-3.5 h-3.5 text-ink-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  ref={searchRef}
                  type="search"
                  value={searchValue}
                  onChange={(e) => onSearch(e.target.value)}
                  placeholder="filter history"
                  aria-label="Filter scan history"
                  className="w-[210px] bg-ink-900 border border-line-strong rounded-md pl-8 pr-12 py-[5px] text-[12px] text-ink-100 placeholder:text-ink-500 focus:outline-none focus:border-accent-600"
                />
                <kbd className="absolute right-2 top-1/2 -translate-y-1/2 font-mono text-[9px] text-ink-500 border border-line-strong rounded px-1 py-[1px]">
                  ⌘K
                </kbd>
              </div>
            )}

            <span className="hidden sm:flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.1em] text-ink-300">
              <span className={`dot ${online === false ? 'bg-red-400' : online ? 'bg-accent-500' : 'bg-ink-500'}`} />
              {statusLabel}
            </span>

            <div className="relative" ref={menuRef}>
              <button
                onClick={() => setMenuOpen((v) => !v)}
                className="w-7 h-7 rounded-md border border-line-strong bg-ink-800 text-ink-100 font-mono text-[11px] font-bold flex items-center justify-center hover:border-accent-600"
                aria-haspopup="menu"
                aria-expanded={menuOpen}
                aria-label={user ? `Account menu for ${user}` : 'Account menu'}
              >
                {initials}
              </button>
              {menuOpen && (
                <div className="absolute right-0 top-full mt-1.5 w-52 panel p-1 z-30" role="menu">
                  <div className="px-2 py-2 border-b border-line">
                    <p className="font-mono text-[9.5px] uppercase tracking-[0.12em] text-ink-500">Signed in as</p>
                    <p className="text-[12.5px] text-ink-100 truncate">{user || 'Not signed in'}</p>
                  </div>
                  <button
                    onClick={() => { setMenuOpen(false); navigate('/dashboard') }}
                    className="w-full text-left px-2 py-1.5 text-[12.5px] text-ink-200 hover:bg-ink-800 rounded"
                    role="menuitem"
                  >
                    Dashboard
                  </button>
                  {token && (
                    <button
                      onClick={() => { setMenuOpen(false); setSecurityOpen(true) }}
                      className="w-full text-left px-2 py-1.5 text-[12.5px] text-ink-200 hover:bg-ink-800 rounded"
                      role="menuitem"
                    >
                      Security
                    </button>
                  )}
                  <button
                    onClick={handleLogout}
                    className="w-full text-left px-2 py-1.5 text-[12.5px] text-red-300 hover:bg-red-500/10 rounded"
                    role="menuitem"
                  >
                    Log out
                  </button>
                </div>
              )}
            </div>
          </div>
        </header>

        <main className="flex-1 px-4 lg:px-5 py-4">{children}</main>

        {token && (
          <SecurityDialog isOpen={securityOpen} onClose={() => setSecurityOpen(false)} token={token} />
        )}
      </div>
    </div>
  )
}
