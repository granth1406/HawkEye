import React from 'react'
import { BrowserRouter, HashRouter, Routes, Route } from 'react-router-dom'
import Home from './pages/Home'
import Login from './pages/Login'
import Overview from './pages/Overview'
import ScanConsole from './pages/ScanConsole'
import Scans from './pages/Scans'
import ScanDetail from './pages/ScanDetail'
import VerifyEmailPage from './pages/VerifyEmailPage'
import ThreatNews from './pages/ThreatNews'
import Settings from './pages/Settings'
import NotFound from './pages/NotFound'
import './index.css'

// A static build served from a plain file host (or opened from disk) has no
// server to rewrite deep links, so the preview build uses hash URLs instead.
const Router = import.meta.env.VITE_HASH_ROUTER === 'true' ? HashRouter : BrowserRouter

/* One way in. The landing is a single screen, /login is the only auth screen,
   /dashboard is the overview, /scan is the console and /scans is the history
   (with /scans/:id the report page). The marketing pages and the separate
   Threat Feeds page are gone: the feeds are a tab in the console. */
export default function App() {
  return (
    <Router>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/login" element={<Login />} />
        <Route path="/dashboard" element={<Overview />} />
        <Route path="/scan" element={<ScanConsole />} />
        <Route path="/scans" element={<Scans />} />
        <Route path="/scans/:id" element={<ScanDetail />} />
        <Route path="/threat-news" element={<ThreatNews />} />
        <Route path="/settings" element={<Settings />} />
        <Route path="/verify-email" element={<VerifyEmailPage />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Router>
  )
}
