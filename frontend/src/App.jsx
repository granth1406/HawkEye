import React from 'react'
import { BrowserRouter, HashRouter, Routes, Route } from 'react-router-dom'
import Home from './pages/Home'
import Login from './pages/Login'
import Dashboard from './components/Dashboard'
import VerifyEmailPage from './pages/VerifyEmailPage'
import ThreatNews from './pages/ThreatNews'
import NotFound from './pages/NotFound'
import './index.css'

// A static build served from a plain file host (or opened from disk) has no
// server to rewrite deep links, so the preview build uses hash URLs instead.
const Router = import.meta.env.VITE_HASH_ROUTER === 'true' ? HashRouter : BrowserRouter

/* One way in. The landing is a single screen, /login is the only auth screen and
   /dashboard is the console. The marketing pages and the separate Threat Feeds
   page are gone: the feeds are a tab in the console. */
export default function App() {
  return (
    <Router>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/login" element={<Login />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/threat-news" element={<ThreatNews />} />
        <Route path="/verify-email" element={<VerifyEmailPage />} />
        <Route path="*" element={<NotFound />} />
      </Routes>
    </Router>
  )
}
