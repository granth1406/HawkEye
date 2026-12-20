// frontend/src/lib/scans.js
//
// Everything the console reads about a stored scan, in one place: the API
// calls, the verdict vocabulary, and the formatting the table and the report
// page share. Numbers are printed exactly as the server measured them, and a
// number the server did not send is printed as a dash rather than a zero.

import { API_BASE, withSession } from './api'

export const VERDICT_LABEL = {
  safe: 'Clean',
  suspicious: 'Suspicious',
  malicious: 'Malicious',
  unknown: 'Not checked',
}

export const verdictLabel = (verdict) => VERDICT_LABEL[String(verdict || '').toLowerCase()] || 'Not checked'

export const verdictPillClass = (verdict) => {
  switch (String(verdict || '').toLowerCase()) {
    case 'malicious':
    case 'breached':
      return 'pill pill-malicious'
    case 'suspicious':
      return 'pill pill-suspicious'
    case 'safe':
    case 'clean':
      return 'pill pill-safe'
    default:
      return 'pill pill-unknown'
  }
}

/** Verdict as a colour token, for dots, bars and tile numbers. */
export const verdictTone = (verdict) => {
  switch (String(verdict || '').toLowerCase()) {
    case 'malicious':
      return 'text-red-300'
    case 'suspicious':
      return 'text-yellow-300'
    case 'safe':
      return 'text-accent-400'
    default:
      return 'text-ink-300'
  }
}

/** 8412 -> "8.4s", 96000 -> "1m 36s", null -> "—". */
export function formatDuration(ms) {
  if (typeof ms !== 'number' || !Number.isFinite(ms) || ms < 0) return '—'
  if (ms < 1000) return `${Math.round(ms)}ms`
  const seconds = ms / 1000
  if (seconds < 60) return `${seconds.toFixed(1)}s`
  const whole = Math.round(seconds)
  return `${Math.floor(whole / 60)}m ${String(whole % 60).padStart(2, '0')}s`
}

/** "9 / 71" when the engines answered, "—" when the report has no engine data. */
export function enginesLabel(hit, total) {
  if (typeof hit !== 'number' || typeof total !== 'number' || total <= 0) return '—'
  return `${hit} / ${total}`
}

export function formatStamp(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const parts = new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  }).formatToParts(d)
  const get = (t) => parts.find((p) => p.type === t)?.value || ''
  return `${get('day')} ${get('month')} · ${get('hour')}:${get('minute')}`
}

export function formatFullStamp(iso) {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return '—'
  const parts = new Intl.DateTimeFormat('en-GB', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
    timeZoneName: 'short',
  }).formatToParts(d)
  const get = (t) => parts.find((p) => p.type === t)?.value || ''
  return `${get('day')} ${get('month').toUpperCase()} ${get('year')} · ${get('hour')}:${get('minute')}:${get('second')} ${get('timeZoneName')}`
}

export function relativeTime(iso) {
  if (!iso) return '—'
  const then = new Date(iso).getTime()
  if (Number.isNaN(then)) return '—'
  const mins = Math.floor((Date.now() - then) / 60000)
  if (mins < 1) return 'just now'
  if (mins < 60) return `${mins}m ago`
  const hours = Math.floor(mins / 60)
  if (hours < 24) return `${hours}h ago`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days}d ago`
  return formatStamp(iso)
}

export const typeLabel = (row) => row?.typeLabel || (row?.type ? row.type[0].toUpperCase() + row.type.slice(1) : 'Scan')

/* ---------------------------------------------------------------- */
/* API                                                              */
/* ---------------------------------------------------------------- */

async function getJson(path) {
  const res = await fetch(`${API_BASE}${path}`, withSession())
  const text = await res.text()
  let body = null
  try {
    body = text ? JSON.parse(text) : null
  } catch (e) {
    body = null
  }
  if (!res.ok) {
    const err = new Error((body && body.error) || `Request failed (${res.status})`)
    err.status = res.status
    err.body = body
    throw err
  }
  return body
}

// The chart buckets by the reader's calendar day, so the browser says which
// zone that is. The server falls back to UTC for anything it does not know.
export const fetchOverview = () =>
  getJson(`/auth/stats?tz=${encodeURIComponent(Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC')}`)

export function fetchScans({ limit = 25, offset = 0, type = '', verdict = '', q = '', sort = 'createdAt', dir = 'desc' } = {}) {
  const params = new URLSearchParams()
  params.set('limit', String(limit))
  params.set('offset', String(offset))
  params.set('sort', sort)
  params.set('dir', dir)
  if (type) params.set('type', type)
  if (verdict) params.set('verdict', verdict)
  if (q) params.set('q', q)
  return getJson(`/scans?${params.toString()}`)
}

export const fetchScan = (id) => getJson(`/scans/${encodeURIComponent(id)}`)

/** The newest report on this account, whole, or null when there is none. */
export const fetchLatestScan = () =>
  getJson('/scans/latest').then((body) => (body && body.scan) || null)

/* ---------------------------------------------------------------- */
/* What a stored report says ran                                    */
/* ---------------------------------------------------------------- */

const step = (label, state, detail) => ({ label, state, detail })

/**
 * The checks that ran for a stored report, in the order the scanner runs them,
 * with what each one returned. Every line comes from the report itself; there
 * are no per-step timestamps here because the report does not carry them, and
 * an invented clock is worse than none.
 */
export function buildTimeline(scan) {
  const details = scan.details || {}
  const result = scan.result || {}
  const steps = []

  if (scan.type === 'url') {
    const sb = result.safeBrowsing
    const matches = sb?.matches?.length || 0
    steps.push(
      step(
        'Google Safe Browsing',
        details.safeBrowsingConfigured === false ? 'skip' : matches > 0 ? 'bad' : 'ok',
        details.safeBrowsingConfigured === false
          ? 'not configured on this server'
          : matches > 0
          ? `${matches} threat match${matches === 1 ? '' : 'es'} across malware, social engineering and unwanted software`
          : 'no match across the four threat types',
      ),
    )

    const stats = result.virusTotal?.data?.attributes?.stats
    const flagged = Number(details.maliciousCount || 0) + Number(details.suspiciousCount || 0)
    const total = stats ? Object.values(stats).reduce((a, b) => a + Number(b || 0), 0) : 0
    steps.push(
      step(
        'VirusTotal · URL',
        details.virusTotalConfigured === false ? 'skip' : !stats ? 'unknown' : flagged > 0 ? 'bad' : 'ok',
        details.virusTotalConfigured === false
          ? 'not configured on this server'
          : !stats
          ? 'no analysis came back for this URL'
          : `${flagged} of ${total} engines flagged it`,
      ),
    )

    const h = details.heuristics
    if (h) {
      steps.push(
        step(
          'Local heuristics',
          h.score >= 70 ? 'bad' : h.score >= 30 ? 'warn' : 'ok',
          `scored ${h.score}/100 · ${(h.signals || []).length} signal${(h.signals || []).length === 1 ? '' : 's'}`,
        ),
      )
    }

    const domain = details.domain
    if (domain) {
      steps.push(
        step(
          'Domain registry (RDAP)',
          domain.ok === false ? 'unknown' : typeof domain.ageDays === 'number' && domain.ageDays < 30 ? 'warn' : 'ok',
          domain.ok === false
            ? 'the registry could not be reached'
            : typeof domain.ageDays === 'number'
            ? `registered ${domain.ageDays} day${domain.ageDays === 1 ? '' : 's'} ago`
            : 'registration age not reported',
        ),
      )
    }
  } else if (scan.type === 'file') {
    const h = details.heuristics
    if (h) {
      steps.push(
        step(
          'Local heuristics',
          h.verdict === 'malicious' ? 'bad' : h.verdict === 'suspicious' ? 'warn' : h.error ? 'unknown' : 'ok',
          h.error ? `could not run: ${h.error}` : `scored ${h.score}/100 · ${h.summary || 'no signals'}`,
        ),
      )
    }

    const engines = details.engines || {}
    if (engines.yara) {
      const matches = engines.yara.matches || []
      steps.push(
        step(
          'YARA',
          matches.length ? 'warn' : engines.yara.error ? 'unknown' : 'ok',
          engines.yara.error
            ? `rules could not be read: ${engines.yara.error}`
            : matches.length
            ? `${matches.length} rule match${matches.length === 1 ? '' : 'es'}: ${matches.slice(0, 3).map((m) => m.rule).join(', ')}`
            : `${engines.yara.rulesLoaded || 0} rules loaded, nothing matched`,
        ),
      )
    }
    if (engines.clamav) {
      steps.push(
        step(
          'ClamAV',
          engines.clamav.infected ? 'bad' : engines.clamav.ok ? 'ok' : 'skip',
          engines.clamav.infected
            ? `signature match: ${engines.clamav.signature || 'unnamed'}`
            : engines.clamav.ok
            ? 'no signature matched'
            : engines.clamav.configured === false
            ? 'not configured on this server'
            : 'engine unreachable',
        ),
      )
    }

    const attrs = result?.data?.attributes
    const vtStats = attrs?.last_analysis_stats
    if (vtStats) {
      const hit = Number(vtStats.malicious || 0) + Number(vtStats.suspicious || 0)
      const total =
        Number(vtStats.malicious || 0) + Number(vtStats.suspicious || 0) + Number(vtStats.harmless || 0) + Number(vtStats.undetected || 0)
      steps.push(step('VirusTotal · file', hit > 0 ? 'bad' : 'ok', `${hit} of ${total} engines flagged it`))
    } else {
      steps.push(
        step(
          'VirusTotal · file',
          details.virusTotal === 'not-configured' ? 'skip' : 'unknown',
          details.virusTotal === 'not-configured'
            ? 'not configured on this server'
            : details.pending
            ? 'VirusTotal was still analysing this file when the report was saved'
            : 'no engine analysis on this report',
        ),
      )
    }
  } else if (scan.type === 'password') {
    const count = Number(result.breachCount || 0)
    steps.push(
      step(
        'Pwned Passwords · k-anonymity',
        count > 0 ? 'bad' : 'ok',
        count > 0
          ? `appears in ${count.toLocaleString()} known breach${count === 1 ? '' : 'es'}`
          : 'not present in the Pwned Passwords corpus',
      ),
    )
    if (result.passwordStrength) {
      steps.push(step('Strength estimate', 'ok', `rated ${result.passwordStrength}`))
    }
  } else if (scan.type === 'email') {
    const count = Number(details.breachCount || 0)
    steps.push(step('Breach directory', count > 0 ? 'bad' : 'ok', count > 0 ? `${count} breaches list this address` : 'no breach lists this address'))
  }

  return steps
}

/**
 * The per-engine answers a report holds, one row each. File and URL reports
 * keep VirusTotal's per-engine map; a password check has one source, so it
 * gets one row. An empty list means the report simply has no per-engine data.
 */
export function buildEngineRows(scan) {
  const result = scan.result || {}
  const details = scan.details || {}
  const rows = []

  const pushVt = (analysis) => {
    const attrs = analysis?.data?.attributes
    const map = attrs?.last_analysis || attrs?.results || {}
    for (const [engine, data] of Object.entries(map)) {
      rows.push({
        engine,
        category: String(data?.category || 'unknown'),
        verdict: data?.result || (data?.category === 'harmless' || data?.category === 'undetected' ? '—' : ''),
        version: data?.engine_version || '',
        method: data?.method || '',
      })
    }
  }

  if (scan.type === 'file') pushVt(result)
  if (scan.type === 'url') pushVt(result.virusTotal)

  // The local engines are rows too, so the table is the whole answer rather
  // than "the engines" with the rest described somewhere else.
  const extra = []
  if (scan.type === 'url' && details.safeBrowsingConfigured !== undefined) {
    const matches = result.safeBrowsing?.matches?.length || 0
    extra.push({
      local: true,
      engine: 'Google Safe Browsing',
      category: details.safeBrowsingConfigured === false ? 'skipped' : matches > 0 ? 'malicious' : 'harmless',
      verdict:
        details.safeBrowsingConfigured === false
          ? 'not configured'
          : matches > 0
          ? matches.map((m) => m.threatType).filter(Boolean).join(', ') || 'threat match'
          : 'no match',
      version: '',
      method: 'url reputation',
    })
  }
  const h = details.heuristics
  if (h) {
    extra.push({
      local: true,
      engine: 'HawkEye heuristics',
      category: h.verdict === 'malicious' ? 'malicious' : h.verdict === 'suspicious' ? 'suspicious' : 'harmless',
      verdict: h.summary || `${h.score}/100`,
      version: '',
      method: 'local, no key',
    })
  }
  if (details.engines?.yara) {
    const y = details.engines.yara
    extra.push({
      local: true,
      engine: 'YARA',
      category: (y.matches || []).length ? 'suspicious' : 'harmless',
      verdict: (y.matches || []).length ? (y.matches || []).map((m) => m.rule).join(', ') : 'no rule matched',
      version: '',
      method: 'pattern rules',
    })
  }
  if (details.engines?.clamav) {
    const c = details.engines.clamav
    extra.push({
      local: true,
      engine: 'ClamAV',
      category: c.infected ? 'malicious' : c.ok ? 'harmless' : 'skipped',
      verdict: c.infected ? c.signature || 'signature match' : c.ok ? 'no signature matched' : c.configured === false ? 'not configured' : 'unreachable',
      version: '',
      method: 'signatures',
    })
  }
  if (scan.type === 'password') {
    const count = Number(result.breachCount || 0)
    extra.push({
      local: true,
      engine: 'Pwned Passwords',
      category: count > 0 ? 'malicious' : 'harmless',
      verdict: count > 0 ? `${count.toLocaleString()} appearances` : 'not found',
      version: '',
      method: 'k-anonymity range lookup',
    })
  }

  // Flagged first, then unknown, then the clean answers: the row a reader
  // came for is at the top of the table.
  const order = { malicious: 0, suspicious: 1, unknown: 2, harmless: 3, undetected: 4 }
  return [...extra, ...rows].sort(
    (a, b) => (order[a.category] ?? 5) - (order[b.category] ?? 5) || a.engine.localeCompare(b.engine),
  )
}
