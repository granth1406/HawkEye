/*
 * Preview-only mock of the HawkEye API.
 *
 * This file exists so the built frontend can run with no backend at all: it
 * replaces window.fetch for `/api/*` with in-browser responses. It is inert
 * unless the build sets VITE_MOCK_API=true, so the normal app is unaffected.
 *
 * Response shapes are copied from the real server:
 *   server/routes/auth.js, server/controllers/urlController.js,
 *   scanController.js and passwordController.js,
 *   twoFactorController.js.
 *
 * Nothing here is a real scan. The verdicts are decided by simple pattern
 * matches so the UI can be clicked through in both its clean and its
 * malicious states.
 */

const FLAG = import.meta.env.VITE_MOCK_API === 'true'

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

const json = (body, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  })

const clock = () => new Date().toTimeString().slice(0, 5)

// Addresses registered during this session, so a duplicate gets the same 409 the
// real API returns.
const MOCK_ACCOUNTS = new Set()

// Email verification, same rules as the server: one code, five attempts,
// sixty-second resend cooldown. The preview code is fixed so the screen can be
// driven by hand.
const MOCK_OTP = '123456'
const MOCK_UNVERIFIED = new Map() // email -> { attempts, lastSentAt }

// File scans that the mock keeps "analysing" for a few checks, so the staged
// progress can be seen without a backend.
const MOCK_SCAN_JOBS = new Map()

const MOCK_2FA_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP'
const MOCK_2FA_MAX_ATTEMPTS = 5
const MOCK_2FA_LOCK_MS = 60 * 1000 // a minute in the preview, fifteen in the app

// The preview is a single page load, so the two facts that must survive a
// reload - 2FA is on, the offer was dismissed - live in localStorage.
const readFlag = (key) => { try { return localStorage.getItem(key) } catch (e) { return null } }
const writeFlag = (key, value) => { try { if (value) localStorage.setItem(key, value); else localStorage.removeItem(key) } catch (e) {} }

const state = {
  twoFactorEnabled: Boolean(readFlag('hawkeye_mock_2fa_enabled')),
  twoFactorVerified: Boolean(readFlag('hawkeye_mock_2fa_enabled')),
  twoFactorBackupCodes: [],
  twoFactorPromptDismissedAt: readFlag('hawkeye_mock_2fa_dismissed'),
  twoFactorFailedAttempts: 0,
  twoFactorLockedUntil: null,
  counts: {
    filesScanned: 41,
    urlsScanned: 79,
    passwordsChecked: 22,
    threatsDetected: 6,
    cleanScans: 141,
    // A scan the upstream engines could not answer. The API counts these
    // separately now, so the mock does too.
    unknownScans: 1,
    totalScans: 148,
  },
  history: [
    { id: 's10', type: 'URL', name: 'chitkara-results-verify.xyz/login', status: 'Malicious', threats: 3, time: '09:41' },
    { id: 's9', type: 'File', name: 'invoice_2026-12.pdf', status: 'Suspicious', threats: 1, time: '09:39' },
    { id: 's8', type: 'URL', name: 'chitkara.edu.in', status: 'Clean', threats: 0, time: '09:40' },
    { id: 's7', type: 'Email', name: 'granth@example.com', status: 'Safe', threats: 0, time: '09:08' },
    { id: 's6', type: 'Password', name: 'k-anonymity lookup', status: 'Malicious', threats: 1, time: '08:54' },
    { id: 's5', type: 'URL', name: 'bit.ly/3xQ · redirect chain 4', status: 'Suspicious', threats: 1, time: '09:35' },
    { id: 's4', type: 'File', name: 'setup_installer_x64.exe', status: 'Malicious', threats: 3, time: '09:02' },
    { id: 's3', type: 'URL', name: 'github.com/granth1406', status: 'Clean', threats: 0, time: '08:47' },
    { id: 's2', type: 'URL', name: 'notion.so/workspace', status: 'Clean', threats: 0, time: '08:31' },
    { id: 's1', type: 'File', name: 'resume_final.docx', status: 'Clean', threats: 0, time: '08:12' },
    { id: 's0', type: 'URL', name: 'archive-check.example', status: 'Not checked', threats: 0, time: '08:04' },
  ],
  chartData: [
    { day: 'Mon', files: 6, urls: 11, passwords: 3, emails: 1 },
    { day: 'Tue', files: 9, urls: 14, passwords: 5, emails: 0 },
    { day: 'Wed', files: 4, urls: 8, passwords: 2, emails: 1 },
    { day: 'Thu', files: 11, urls: 17, passwords: 6, emails: 2 },
    { day: 'Fri', files: 7, urls: 12, passwords: 4, emails: 1 },
    { day: 'Sat', files: 2, urls: 9, passwords: 1, emails: 1 },
    { day: 'Sun', files: 2, urls: 8, passwords: 1, emails: 0 },
  ],
}

const pushHistory = (type, name, status, threats) => {
  state.history = [
    { id: `m${Date.now()}`, type, name, status, threats, time: clock() },
    ...state.history,
  ].slice(0, 12)
  state.counts.totalScans += 1
  if (threats > 0) state.counts.threatsDetected += 1
  else state.counts.cleanScans += 1
}

const statsPayload = () => ({
  ...state.counts,
  lastScan: new Date().toISOString(),
  history: state.history,
  chartData: state.chartData,
})

/* ---------------- scan results ---------------- */


/**
 * Local heuristic results, shaped exactly like the server's
 * utils/heuristics output. Canned, but the weights and wording match the real
 * module so the panel reads the same in the preview as in the app.
 */
const fileHeuristics = (name) => {
  const malicious = /\.(exe|scr|bat|dll|apk)$/i.test(name) || /disagree/i.test(name)
  const office = /\.(docm|xlsm|pptm)$/i.test(name)
  const signals = []

  if (malicious) {
    signals.push(
      { id: 'pe_rwx_section', weight: 30, label: 'Writable and executable section', detail: '.packd is both writable and executable - that is how self-modifying code hides.' },
      { id: 'entropy_packed', weight: 30, label: 'Packed section', detail: 'Section .packd has entropy 7.86/8.0 - packed or encrypted code.' },
      { id: 'pe_entrypoint_outside', weight: 25, label: 'Entry point outside every section', detail: 'AddressOfEntryPoint 0x999999 falls in no section - a classic packer/stub layout.' },
      { id: 'pe_nonstandard_sections', weight: 15, label: 'Non-standard section names', detail: 'Sections named .packd, zzz - packers and protectors rename sections.' },
      { id: 'pe_unsigned', weight: 15, label: 'Not digitally signed', detail: 'No Authenticode signature. Most legitimate Windows software is signed.' },
      { id: 'pe_zero_timestamp', weight: 10, label: 'Build timestamp zeroed', detail: 'The PE header has no build time, which packed binaries often do.' },
    )
  } else if (office) {
    signals.push(
      { id: 'office_macro', weight: 40, label: 'VBA macro project', detail: 'The package contains vbaProject.bin - a macro that runs when the document is opened.' },
      { id: 'office_autoexec', weight: 20, label: 'Auto-executing macro entry point', detail: 'Contains an AutoOpen handler - code that runs without the user clicking anything.' },
    )
  } else if (/\.(pdf|zip|rar)$/i.test(name)) {
    signals.push({ id: 'pdf_javascript', weight: 20, label: 'PDF contains JavaScript', detail: 'The document carries JavaScript, which is used to exploit readers.' })
  }

  const score = Math.min(100, signals.reduce((sum, s) => sum + s.weight, 0))
  return {
    engine: 'heuristics',
    version: 1,
    kind: 'file',
    score,
    verdict: score >= 80 ? 'malicious' : score >= 40 ? 'suspicious' : 'unknown',
    summary: signals.length ? `${signals.length} signals, score ${score}/100` : 'no file signals fired, score 0/100',
    signals,
    thresholds: { suspicious: 40, malicious: 80 },
  }
}

const urlHeuristics = (target) => {
  const signals = []
  if (/verify\.xyz|phish|free-|login-|secure-/i.test(target)) {
    signals.push(
      { id: 'brand_lookalike', weight: 30, label: 'Imitates chitkara', detail: 'The host mentions chitkara but is chitkara-results-verify.xyz, not the institute\'s own domain.' },
      { id: 'many_subdomains', weight: 15, label: '4 subdomains', detail: 'Long chains of subdomains are used to push the real domain out of sight on a phone.' },
    )
  }
  if (/bit\.ly|t\.co|tinyurl/i.test(target)) {
    signals.push({ id: 'shortener', weight: 15, label: 'Link shortener', detail: 'The shortener hides the destination; the real target is only visible after the redirect.' })
  }
  const score = Math.min(100, signals.reduce((sum, s) => sum + s.weight, 0))
  return {
    engine: 'heuristics',
    version: 1,
    kind: 'url',
    score,
    verdict: score >= 80 ? 'malicious' : score >= 40 ? 'suspicious' : 'unknown',
    summary: signals.length ? `${signals.length} signals, score ${score}/100` : 'no url signals fired, score 0/100',
    signals,
    thresholds: { suspicious: 40, malicious: 80 },
  }
}

const urlVerdict = (target) => {
  const bad = /(verify\.xyz|phish|malware|free-|\.top(\/|$)|bit\.ly|login-|secure-)/i.test(target)
  if (!bad) {
    return {
      id: 'mock-url-clean',
      verdict: 'clean',
      safeBrowsing: 'no-threats',
      virusTotal: '0 detections',
      stats: { harmless: 84, malicious: 0, suspicious: 0, undetected: 10, timeout: 0 },
    }
  }
  return {
    id: 'mock-url-malicious',
    verdict: 'malicious',
    safeBrowsing: 'threat-found',
    virusTotal: '6 detections',
    stats: { harmless: 68, malicious: 6, suspicious: 2, undetected: 18, timeout: 0 },
  }
}

const fileVerdict = (name) => {
  const malicious = /\.(exe|scr|bat|dll|apk)$/i.test(name)
  const suspicious = /\.(pdf|docm|xlsm|zip|rar)$/i.test(name)
  if (malicious) {
    return {
      id: 'mock-file-malicious',
      verdict: 'malicious',
      hash: '9f2c1d7b4a8e6f0c3b5d7e9a1c2f4b6d8e0a3c5f7b9d1e3a5c7f9b0d2e4a6c8f',
      result: {
        data: {
          attributes: {
            last_analysis_stats: { malicious: 18, suspicious: 3, undetected: 51, harmless: 0, timeout: 0 },
            last_analysis: {
              Fortinet: { category: 'malicious', result: 'W32/Emotet.CD' },
              Sophos: { category: 'malicious', result: 'Troj/Emotet-B' },
              Kaspersky: { category: 'malicious', result: 'HEUR:Trojan.Win32' },
              ESET: { category: 'malicious', result: 'Win32/Emotet.AB' },
              BitDefender: { category: 'malicious', result: 'Trojan.GenericKD' },
              CrowdStrike: { category: 'suspicious', result: 'suspicious.low.ml' },
              Microsoft: { category: 'undetected', result: null },
            },
          },
        },
      },
    }
  }
  if (suspicious) {
    return {
      id: 'mock-file-suspicious',
      verdict: 'suspicious',
      hash: '4a1c9e2b7d3f5a8c0e6b2d4f7a9c1e3b5d8f0a2c4e6b8d1f3a5c7e9b0d2f4a6c',
      result: {
        data: {
          attributes: {
            last_analysis_stats: { malicious: 0, suspicious: 1, undetected: 69, harmless: 2, timeout: 0 },
            last_analysis: {
              Fortinet: { category: 'undetected', result: null },
              Sophos: { category: 'suspicious', result: 'PDF/EmbeddedUrl' },
              Kaspersky: { category: 'undetected', result: null },
              ESET: { category: 'undetected', result: null },
              Microsoft: { category: 'undetected', result: null },
            },
          },
        },
      },
    }
  }
  return {
    id: 'mock-file-clean',
    verdict: 'safe',
    hash: '2b8f1d6a4c9e3b7d0f5a2c8e1b4d7f9a0c3e6b2d5f8a1c4e7b0d3f6a9c2e5b8d',
    result: {
      data: {
        attributes: {
          last_analysis_stats: { malicious: 0, suspicious: 0, undetected: 62, harmless: 10, timeout: 0 },
          last_analysis: {
            Fortinet: { category: 'undetected', result: null },
            Sophos: { category: 'undetected', result: null },
            Kaspersky: { category: 'undetected', result: null },
            ESET: { category: 'undetected', result: null },
            Microsoft: { category: 'undetected', result: null },
          },
        },
      },
    },
  }
}

const passwordVerdict = (password) => {
  const common = /^(password|passw0rd|12345678?|123456789|qwerty|letmein|admin|iloveyou|welcome)/i.test(password)
  if (common) {
    return {
      breached: true,
      breachCount: 1204,
      severity: 'critical',
      verdict: 'malicious',
      message: 'This password has been found in 1204 data breaches. Do not use it!',
      recommendations: [
        'Choose a password you have never used anywhere else',
        'Use a password manager to generate and store unique passwords',
        'Enable two-factor authentication on accounts that offer it',
      ],
    }
  }
  return {
    breached: false,
    breachCount: 0,
    severity: 'low',
    verdict: 'safe',
    message: 'Good news: this password did not turn up in any known breach.',
    recommendations: [
      'Keep it unique to this one account',
      'Store it in a password manager rather than reusing it',
    ],
  }
}

const mockQr = () => {
  const cells = 21
  let rects = ''
  const inFinder = (x, y) =>
    (x < 7 && y < 7) || (x >= cells - 7 && y < 7) || (x < 7 && y >= cells - 7)
  for (let y = 0; y < cells; y++) {
    for (let x = 0; x < cells; x++) {
      let on
      if (inFinder(x, y)) {
        const fx = x >= cells - 7 ? x - (cells - 7) : x
        const fy = y >= cells - 7 ? y - (cells - 7) : y
        const ring = fx === 0 || fy === 0 || fx === 6 || fy === 6
        const core = fx >= 2 && fx <= 4 && fy >= 2 && fy <= 4
        on = ring || core
      } else {
        on = ((x * 7 + y * 13 + x * y) % 5) % 2 === 0
      }
      if (on) rects += `<rect x="${x * 8}" y="${y * 8}" width="8" height="8"/>`
    }
  }
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="168" height="168" viewBox="0 0 168 168"><rect width="168" height="168" fill="#ffffff"/><g fill="#0a0c0f">${rects}</g></svg>`
  return `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`
}

const backupCodes = () =>
  Array.from({ length: 8 }, (_, i) =>
    `HAWK-${String(1000 + i * 37).slice(0, 4)}-${String(4820 + i * 91).slice(0, 4)}`,
  )

/* ---------------- routing ---------------- */


/* ---- the engines that sit beside VirusTotal and the heuristics ---- */
const mockEngines = (name) => {
  const eicar = /eicar/i.test(name)
  const macro = /\.(docm|xlsm|pptm)$/i.test(name)
  const pdfish = /\.pdf$/i.test(name)
  const exe = /\.(exe|scr|bat|dll)$/i.test(name)
  const yaraMatches = eicar
    ? [{ rule: 'HawkEye_EICAR_Test_File', severity: 'high', author: 'HawkEye starter ruleset', description: 'The EICAR antivirus test string.', tags: ['test'], offset: 0 }]
    : exe
    ? [
        { rule: 'HawkEye_PowerShell_Encoded_Command', severity: 'high', author: 'HawkEye starter ruleset', description: 'A PowerShell launch with a base64-encoded command.', tags: ['dropper'], offset: 412 },
        { rule: 'HawkEye_Generic_Base64_Loader', severity: 'low', author: 'HawkEye starter ruleset', description: 'A long base64 blob next to an eval-style call.', tags: [], offset: 2048 },
      ]
    : pdfish
    ? [{ rule: 'HawkEye_PDF_Launch_Embedded', severity: 'medium', author: 'HawkEye starter ruleset', description: 'A PDF that launches an action and carries an embedded file.', tags: [], offset: 1180 }]
    : []

  return {
    yara: { matches: yaraMatches, highSeverity: yaraMatches.filter((m) => m.severity === 'high').map((m) => m.rule), rulesLoaded: 5, errors: [] },
    clamav: eicar
      ? { configured: true, ok: true, infected: true, signature: 'Eicar-Test-Signature' }
      : exe
      ? { configured: true, ok: true, infected: true, signature: 'Win.Trojan.Emotet-9871' }
      : { configured: true, ok: true, infected: false },
    document: pdfish
      ? {
          kind: 'pdf',
          facts: { pdf_javascript: true, pdf_autoaction: true, pdf_launch: false, pdf_embedded: true, pdf_objstm: false, pdf_xfa: false },
          signals: [
            { id: 'pdf_javascript', weight: 20, label: 'Runs JavaScript', detail: 'The document contains JavaScript, which can exploit the reader or fetch a payload.' },
            { id: 'pdf_autoaction', weight: 25, label: 'Acts on open', detail: 'An /OpenAction dictionary runs something as soon as the file is opened.' },
            { id: 'pdf_embedded', weight: 30, label: 'Carries embedded files', detail: 'The document embeds other files, the usual way a PDF delivers a payload.' },
          ],
        }
      : macro
      ? {
          kind: 'ooxml',
          facts: {
            entries: 14,
            hasVba: true,
            autoExec: ['AutoOpen'],
            vbaExcerpt: 'Sub AutoOpen()\nCreateObject("WScript.Shell").Run "powershell -nop -w hidden -enc SQBFAFgA"\nEnd Sub',
          },
          signals: [
            { id: 'vba_macro', weight: 40, label: 'VBA macro project', detail: 'The document carries a VBA project; macros run when content is enabled.' },
            { id: 'vba_autoexec', weight: 20, label: 'Auto-exec entry point: AutoOpen', detail: 'These run without the user clicking anything.' },
            { id: 'vba_shell', weight: 30, label: 'Macro calls the shell', detail: 'The macro source invokes a shell or script host.' },
          ],
        }
      : null,
  }
}

const mockRedirects = (target) => {
  const shortener = /(bit\.ly|tinyurl|t\.co|is\.gd|short)/i.test(target)
  if (!shortener) {
    return { start: target, final: target, hops: [{ url: target, status: 200, contentType: 'text/html' }], hopCount: 1, truncated: false, blocked: null }
  }
  const bad = /(verify\.xyz|phish|malware)/i.test(target)
  const final = bad ? 'https://verify.xyz/login' : 'https://example.com/landing'
  return {
    start: target,
    final,
    hops: [
      { url: target, status: 301, contentType: null },
      { url: 'https://hop.example/r/9f2c', status: 302, contentType: null },
      { url: final, status: 200, contentType: 'text/html' },
    ],
    hopCount: 3,
    truncated: false,
    blocked: null,
  }
}

const mockArchive = (name) => (/archive|bundle|zip/i.test(name) ? {
  ok: true,
  entries: 4,
  files: [
    { name: 'notes.txt', size: 1840, verdict: 'unknown', score: 0, type: 'text', yara: [] },
    { name: 'invoice.pdf', size: 88 * 1024, verdict: 'suspicious', score: 45, type: 'pdf', yara: ['HawkEye_PDF_Launch_Embedded'] },
    { name: 'eicar.com', size: 68, verdict: 'malicious', score: 60, type: 'text', yara: ['HawkEye_EICAR_Test_File'] },
    { name: 'nested.zip', size: 12 * 1024, verdict: 'malicious', score: 60, type: 'zip', yara: [], children: [{ name: 'payload.exe', size: 4096, verdict: 'malicious' }] },
  ],
  refused: [{ name: '../../etc/passwd', reason: 'path escapes the archive root' }],
  totals: { bytes: 108 * 1024, analysed: 4, refused: 1 },
  truncated: false,
} : null)

const mockDomain = (target) => {
  const bad = /(verify\.xyz|phish|malware|free-|\.top(\/|$)|login-|secure-)/i.test(target)
  const host = (() => { try { return new URL(target).hostname } catch { return target } })()
  return bad
    ? { ok: true, domain: host, registeredAt: new Date(Date.now() - 4 * 86400000).toISOString(), ageDays: 4, registrar: 'NameSilo, LLC', cached: false }
    : { ok: true, domain: host, registeredAt: '2011-03-14T00:00:00Z', ageDays: 5700, registrar: 'MarkMonitor Inc.', cached: false }
}

const FEED_STATUS = {
  feeds: [
    { id: 'urlhaus', name: 'URLhaus', keyEnv: 'URLHAUS_API_KEY', configured: true, kinds: ['url', 'domain', 'hash'] },
    { id: 'malwarebazaar', name: 'MalwareBazaar', keyEnv: 'MALWAREBAZAAR_API_KEY', configured: true, kinds: ['hash'] },
    { id: 'openphish', name: 'OpenPhish', keyEnv: null, configured: true, kinds: ['url'], freshness: { count: 300, updatedAt: new Date(Date.now() - 42 * 60000).toISOString(), ageMinutes: 42, stale: false, lastError: null } },
    { id: 'abuseipdb', name: 'AbuseIPDB', keyEnv: 'ABUSEIPDB_API_KEY', configured: false, kinds: ['ip'] },
  ],
  configured: 3,
  total: 4,
  lastLookupAt: new Date(Date.now() - 3600 * 1000).toISOString(),
}

const HOST_RE = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i

/** Same classification as server/controllers/feedsController.js. */
const classifyFeedValue = (raw) => {
  const v = String(raw || '').trim()
  if (!v) return { error: 'Type a hash, URL, IP address or domain.' }
  if (/^[0-9a-f]{32,64}$/i.test(v)) return { kind: 'hash', value: v.toLowerCase() }
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every((p) => Number(p) <= 255)) return { kind: 'ip', value: v }
  if (/^https?:\/\//i.test(v)) return { kind: 'url', value: v }
  const m = /^([^/?#\s]+)([/?#].*)?$/.exec(v)
  const host = m ? m[1] : v
  const rest = (m && m[2]) || ''
  if (/\s/.test(host)) return { error: 'That does not look like a host. Use a domain like example.com, a full URL, an IP address or a file hash.' }
  if (!host.includes('.')) return { error: 'Add the .com - this box checks full hosts, not names.' }
  if (!HOST_RE.test(host)) return { error: 'That does not look like a host. Use a domain like example.com, a full URL, an IP address or a file hash.' }
  return rest ? { kind: 'url', value: `https://${host}${rest}` } : { kind: 'domain', value: host.toLowerCase() }
}

const mockFeedLookup = (raw) => {
  const classified = classifyFeedValue(raw)
  if (classified.error) return json({ error: classified.error, code: 'FEED_VALUE_INVALID' }, 400)
  const { kind } = classified
  const v = classified.value
  const bad = /(verify\.xyz|phish|malware|free-|\.top(\/|$)|login-|secure-|sklsckkslkss)/i.test(v)
  const results = []
  if (kind === 'url') {
    results.push({ id: 'urlhaus', name: 'URLhaus', ok: true, found: bad, detail: bad ? '3 record(s), malware_download' : 'no record' })
    results.push({
      id: 'openphish',
      name: 'OpenPhish',
      ok: true,
      found: bad,
      detail: bad ? 'the host is on the feed' : 'not on the feed',
      matchType: bad ? 'host' : null,
      updatedAt: new Date(Date.now() - 42 * 60000).toISOString(),
      count: 300,
      stale: false,
      raw: bad ? { matched: 'host' } : null,
    })
  } else if (kind === 'hash') {
    const known = /^275a021b/i.test(v)
    results.push({ id: 'malwarebazaar', name: 'MalwareBazaar', ok: true, found: known, detail: known ? 'Eicar-Test-Signature, txt' : 'no record' })
    results.push({ id: 'urlhaus', name: 'URLhaus', ok: true, found: false, detail: 'no record' })
  } else if (kind === 'ip') {
    results.push({ id: 'abuseipdb', name: 'AbuseIPDB', ok: false, found: false, reason: 'not_configured', detail: 'not configured' })
  } else {
    results.push({ id: 'urlhaus', name: 'URLhaus', ok: true, found: bad, detail: bad ? 'host seen in 4 URLs' : 'no record' })
  }
  return { value: v, kind, checked: results.length, configured: 3, hits: results.filter((r) => r.found), results }
}

/* ---- Threat News: sample rows in the shape the server returns ---- */
const mockNews = () => {
  const now = Date.now()
  const ago = (m) => new Date(now - m * 60000).toISOString()
  const threats = [
    ['http://17a39c34-atarimworker.dev/stores/page/8065', 'atarimworker.dev', 'phishing', [], 12],
    ['https://login-verify-account.top/session', 'login-verify-account.top', 'credential_phishing', [], 34],
    ['https://cdn-update-free.example/payload.exe', 'cdn-update-free.example', 'malware_download', ['exe'], 48],
    ['http://185.203.116.14/bin.sh', '185.203.116.14', 'botnet_cc', ['elf'], 61],
    ['https://invoice-secure.xyz/view', 'invoice-secure.xyz', 'phishing', [], 75],
    ['https://micros0ft-login.com/auth', 'micros0ft-login.com', 'credential_phishing', [], 88],
    ['http://malware-drop.example/loader.js', 'malware-drop.example', 'payload_delivery', ['js'], 96],
    ['https://paypa1-confirm.net/verify', 'paypa1-confirm.net', 'phishing', [], 110],
    ['https://update-flash-player.example/setup.msi', 'update-flash-player.example', 'malware_download', [], 124],
    ['http://rentry-drop.example/notes', 'rentry-drop.example', 'malware', ['doc'], 140],
    ['https://secure-billing-check.top/portal', 'secure-billing-check.top', 'phishing', [], 152],
    ['https://drive-share-docs.example/open', 'drive-share-docs.example', 'phishing', [], 166],
  ].map(([value, host, threatType, tags, mins], i) => ({
    id: `mock-threat-${i}`,
    kind: 'threat',
    feed: i % 3 === 0 ? 'MalwareBazaar' : 'OpenPhish',
    value,
    host,
    threatType,
    tags,
    firstSeen: ago(mins + 30),
    lastSeen: ago(mins),
    online: null,
    publishedAt: ago(mins),
    plain: {
      label:
        threatType === 'phishing' || threatType === 'credential_phishing'
          ? 'Fake login page'
          : threatType === 'malware_download' || threatType === 'payload_delivery'
          ? 'Malware link'
          : threatType === 'botnet_cc'
          ? 'Attack server'
          : 'Reported link',
      sentence:
        threatType === 'phishing' || threatType === 'credential_phishing'
          ? 'A fake login page built to steal a password.'
          : threatType === 'malware_download' || threatType === 'payload_delivery'
          ? 'A link that tries to install malware on your computer.'
          : threatType === 'botnet_cc'
          ? 'A server that tells infected computers what to do.'
          : 'A link that has been reported as hostile.',
      action:
        threatType === 'phishing' || threatType === 'credential_phishing'
          ? 'Do not enter anything on that page. If you already did, change that password and turn on two-factor there.'
          : 'Do not open it. Delete the message that brought it.',
    },
  }))

  const headlines = [
    ['BleepingComputer', 'Ransomware gang leaks data from a healthcare supplier', 18],
    ['The Hacker News', 'Critical flaw in a widely used file transfer tool is exploited in the wild', 42],
    ['Krebs on Security', 'The Rise of the "Click Fix" Scam', 70],
    ['SANS ISC', 'Probing for AI Tooling: MCP Scans and AI-Named SSH Logins', 95],
    ['BleepingComputer', 'Fake browser updates push infostealers through malvertising', 130],
    ['The Hacker News', 'New phishing kit targets Microsoft 365 with real-time relay', 158],
  ].map(([source, title, mins], i) => ({
    id: `mock-headline-${i}`,
    kind: 'headline',
    title,
    url: 'https://example.com/article',
    source,
    sourceId: source.toLowerCase().split(' ')[0],
    publishedAt: ago(mins),
    body:
      'Researchers describe a campaign that has been running for several weeks, the infrastructure behind it, and what defenders can look for. The publisher summarised the findings in the feed.',
    hasFullContent: i % 2 === 0,
    plain: { label: 'News', sentence: title, action: null },
  }))

  const items = [...threats, ...headlines].sort((a, b) => new Date(b.publishedAt) - new Date(a.publishedAt))
  return {
    generatedAt: new Date().toISOString(),
    items,
    sources: [
      { id: 'openphish', name: 'OpenPhish', state: 'live', itemCount: 300, fetchedAt: ago(42) },
      { id: 'urlhaus', name: 'URLhaus', state: 'live', itemCount: 12, fetchedAt: ago(42) },
      { id: 'malwarebazaar', name: 'MalwareBazaar', state: 'not-configured', itemCount: 0, fetchedAt: null },
      { id: 'thn', name: 'The Hacker News', state: 'live', itemCount: 20, fetchedAt: ago(3) },
      { id: 'bleeping', name: 'BleepingComputer', state: 'live', itemCount: 15, fetchedAt: ago(3) },
      { id: 'krebs', name: 'Krebs on Security', state: 'cached', itemCount: 10, fetchedAt: ago(35) },
      { id: 'sans', name: 'SANS ISC', state: 'unavailable', itemCount: 0, fetchedAt: null },
    ],
    counts: { threats: threats.length, headlines: headlines.length },
  }
}

/* Settings, in the preview only. The real server stores a key encrypted and
   never returns it; here nothing is stored at all, and the state a row reports
   is the whole of it. */
const MOCK_KEY_STATE = new Map()

const MOCK_KEY_ROWS = () => [
  {
    id: 'virusTotal',
    label: 'VirusTotal',
    envVars: ['VT_API_KEY'],
    usedBy: 'Engine detections on file scans and URL scans.',
    help: 'https://www.virustotal.com/gui/my-apikey',
    placeholder: 'VirusTotal API key',
  },
  {
    id: 'safeBrowsing',
    label: 'Google Safe Browsing',
    envVars: ['GOOGLE_API_KEY'],
    usedBy: 'The threat check on URL scans.',
    help: 'https://console.cloud.google.com/apis/credentials',
    placeholder: 'Google API key',
  },
  {
    id: 'hibp',
    label: 'Have I Been Pwned',
    envVars: ['HIBP_API_KEY'],
    usedBy:
      'The breach directory. The password check itself uses the keyless Pwned Passwords range API, so nothing in this build calls out with this key yet.',
    help: 'https://haveibeenpwned.com/API/Key',
    placeholder: 'HaveIBeenPwned API key',
  },
  {
    id: 'threatFeeds',
    label: 'Abuse.ch (URLhaus + MalwareBazaar)',
    envVars: ['URLHAUS_API_KEY', 'MALWAREBAZAAR_API_KEY'],
    usedBy: 'Live threat-feed lookups you run from the console. The shared blocklist refresh keeps using the server key.',
    help: 'https://auth.abuse.ch/',
    placeholder: 'abuse.ch Auth-Key',
  },
  {
    id: 'abuseIpdb',
    label: 'AbuseIPDB',
    envVars: ['ABUSEIPDB_API_KEY'],
    usedBy: 'IP reputation in the threat-feed lookup.',
    help: 'https://www.abuseipdb.com/account/api',
    placeholder: 'AbuseIPDB API key',
  },
]

const mockKeyRow = (row) => {
  const custom = MOCK_KEY_STATE.has(row.id)
  const source = custom ? 'user' : row.id === 'hibp' ? 'none' : 'server'
  return {
    ...row,
    source,
    set: source !== 'none',
    custom,
    updatedAt: custom ? MOCK_KEY_STATE.get(row.id) : null,
  }
}

const mockSettings = () => ({
  account: {
    name: 'Granth',
    email: 'granth@example.com',
    signIn: 'password',
    hasPassword: true,
    emailVerified: true,
    memberSince: new Date(Date.now() - 1000 * 60 * 60 * 24 * 40).toISOString(),
    twoFactorEnabled: state.twoFactorEnabled,
  },
  keys: MOCK_KEY_ROWS().map(mockKeyRow),
  quota: {
    scansUsed: 18,
    scansLimit: 100,
    scansRemaining: 82,
    uploadsUsed: 3,
    uploadsLimit: 25,
    uploadBytesUsed: 12 * 1024 * 1024,
    uploadBytesLimit: 100 * 1024 * 1024,
    scansPerHour: 40,
    resetsAt: new Date(new Date().setUTCHours(24, 0, 0, 0)).toISOString(),
  },
})

const route = async (fullPath, method, init) => {
  const queryString = fullPath.includes('?') ? fullPath.slice(fullPath.indexOf('?') + 1) : ''
  const path = fullPath.split('?')[0]
  const body = (() => {
    try {
      if (!init || !init.body) return null
      if (typeof init.body === 'string') return JSON.parse(init.body)
      return init.body
    } catch {
      return null
    }
  })()

  if (path === '/api/auth/stats' && method === 'GET') return statsPayload()

  if (path === '/api/settings' && method === 'GET') {
    await delay(150)
    return json(mockSettings())
  }

  if (path.startsWith('/api/settings/keys/') && (method === 'PUT' || method === 'DELETE')) {
    await delay(200)
    const provider = path.slice('/api/settings/keys/'.length)
    const row = MOCK_KEY_ROWS().find((r) => r.id === provider)
    if (!row) {
      return json(
        {
          error: `${provider} is not a key you can change here.`,
          code: 'PROVIDER_NOT_EDITABLE',
          editable: MOCK_KEY_ROWS().map((r) => r.id),
        },
        404
      )
    }
    if (method === 'PUT') {
      const value = String((body && body.key) || '').trim()
      if (!value) return json({ error: 'Paste the key you want to save.', code: 'KEY_REQUIRED' }, 400)
      if (value.length < 8) return json({ error: 'That is too short to be a key.', code: 'KEY_TOO_SHORT' }, 400)
      if (/\s/.test(value)) return json({ error: 'A key cannot contain spaces or line breaks.', code: 'KEY_HAS_SPACE' }, 400)
      MOCK_KEY_STATE.set(provider, new Date().toISOString())
      return json({ key: mockKeyRow(row), message: `${row.label} key saved. It is used from your next scan.` })
    }
    MOCK_KEY_STATE.delete(provider)
    const cleared = mockKeyRow(row)
    return json({
      key: cleared,
      message:
        cleared.source === 'server'
          ? `Your ${row.label} key is gone. The server's key is used again.`
          : `Your ${row.label} key is gone. No key is set for it now.`,
    })
  }

  if (path === '/api/auth/change-password' && method === 'POST') {
    await delay(300)
    if (!body || !body.currentPassword) return json({ error: 'Enter your current password.', code: 'CURRENT_REQUIRED' }, 400)
    if (!body.newPassword || String(body.newPassword).length < 8) {
      return json({ error: 'Password must be at least 8 characters.', code: 'WEAK_PASSWORD' }, 400)
    }
    if (body.currentPassword === body.newPassword) {
      return json({ error: 'The new password is the same as the current one.', code: 'PASSWORD_UNCHANGED' }, 400)
    }
    return json({ message: 'Password changed.' })
  }

  if (path === '/api/news' && method === 'GET') {
    await delay(400)
    if (readFlag('hawkeye_news_force_fail')) {
      return json({ error: 'every source is unavailable', code: 'NEWS_FAILED' }, 500)
    }
    return mockNews()
  }

  if (path === '/api/feeds/status' && method === 'GET') {
    await delay(200)
    return FEED_STATUS
  }

  if (path.startsWith('/api/feeds/lookup') && method === 'GET') {
    await delay(500)
    const q = new URLSearchParams(queryString).get('q') || ''
    return mockFeedLookup(q)
  }

  if (path === '/api/url/scan' && method === 'POST') {
    await delay(420)
    const target = (body && body.url) || 'unknown'
    // A URL containing "ratelimit" shows what a partial answer looks like.
    if (/ratelimit/i.test(target)) {
      const partial = {
        id: 'mock-url-partial',
        verdict: 'safe',
        safeBrowsing: 'clean',
        virusTotal: 'unavailable',
        stats: null,
        warnings: ['VirusTotal is rate limiting this server, so only Safe Browsing was checked.'],
      }
      pushHistory('URL', target, 'Clean', 0)
      return partial
    }

    const result = urlVerdict(target)
    result.domain = mockDomain(target)
    result.redirects = mockRedirects(target)
    const heuristic = urlHeuristics(target)
    const vtRateLimited = /ratelimit/i.test(target)
    result.heuristics = heuristic
    result.disagreement = heuristic.score >= 40 && result.verdict === 'clean' ? 'heuristics-only' : null
    result.warnings = vtRateLimited
      ? ['VirusTotal is rate limiting this server, so this verdict comes from the local analysis alone. Try again in a minute for the engines.']
      : []
    pushHistory('URL', target, result.verdict === 'clean' ? 'Clean' : 'Malicious', result.stats.malicious + result.stats.suspicious)
    state.counts.urlsScanned += 1
    return result
  }

  if (path === '/api/scan/file' && method === 'POST') {
    await delay(900)
    let name = 'file'
    if (body && typeof body.get === 'function') {
      name = body.get('file')?.name || body.get('name') || 'file'
    }

    // File names that reproduce each failure the real server can return, so the
    // states can be checked without a backend.
    if (/slow|stuck/i.test(name)) {
      // Same handoff the real server makes: 202 plus an id to poll.
      const id = `mock-scan-${MOCK_SCAN_JOBS.size + 1}`
      MOCK_SCAN_JOBS.set(id, { name, attempts: 0, never: /stuck/i.test(name) })
      pushHistory('File', name, 'Not checked', 0)
      return json(
        {
          id,
          status: 'analysing',
          code: 'SCAN_ANALYSING',
          message:
            'VirusTotal is analysing this file. A file it has not seen before usually takes 30 seconds to a few minutes.',
        },
        202,
      )
    }
    if (/rate/i.test(name) || /nokey/i.test(name)) {
      const noKey = /nokey/i.test(name)
      const heuristic = fileHeuristics('setup.exe')
      const verdict = heuristic.verdict === 'unknown' ? 'clean' : heuristic.verdict
      const label = verdict === 'clean' ? 'Clean' : verdict === 'suspicious' ? 'Suspicious' : 'Malicious'
      pushHistory('File', name, label, 0)
      return json({
        id: `mock-scan-offline-${Date.now()}`,
        verdict,
        result: null,
        hash: '6c1b9f2d8a4e7c0b3d5f9a1e6c8b2d4f7a0c3e5b8d1f2a4c6e9b0d3f5a7c1e8b',
        heuristics: heuristic,
        virusTotal: noKey ? 'not-configured' : 'rate-limited',
        disagreement: null,
        warnings: [
          noKey
            ? 'VirusTotal is not configured on this server, so this is the local analysis alone. Set VT_API_KEY in server/.env for engine detections.'
            : 'VirusTotal is rate limiting this server, so this verdict comes from the local analysis alone. Try again in a minute for the engines.',
        ],
      })
    }
    const result = fileVerdict(name)
    result.heuristics = fileHeuristics(name)
    const engines = mockEngines(name)
    result.engines = engines
    result.document = engines.document
    result.archive = mockArchive(name)
    if (result.archive) engines.archive = result.archive
    if (/disagree/i.test(name)) {
      result.verdict = 'suspicious'
      result.disagreement = 'heuristics-only'
    }
    const label = result.verdict === 'clean' ? 'Clean' : result.verdict === 'suspicious' ? 'Suspicious' : 'Malicious'
    const stats = result.result.data.attributes.last_analysis_stats
    pushHistory('File', name, label, stats.malicious + stats.suspicious)
    state.counts.filesScanned += 1
    return result
  }

  // One check per call, exactly like GET /api/scan/file/:id on the server.
  if (path.startsWith('/api/scan/file/') && method === 'GET') {
    const id = path.split('/').pop()
    const job = MOCK_SCAN_JOBS.get(id) || { name: 'file', attempts: 0 }
    job.attempts += 1
    MOCK_SCAN_JOBS.set(id, job)
    await delay(400)
    if (job.never || job.attempts < 3) {
      return json(
        { id, status: 'analysing', stage: 'queued', attempts: job.attempts, message: 'VirusTotal is still analysing this file.' },
        202,
      )
    }
    const result = fileVerdict(job.name)
    result.heuristics = fileHeuristics(job.name)
    const label = result.verdict === 'clean' ? 'Clean' : result.verdict === 'suspicious' ? 'Suspicious' : 'Malicious'
    const row = state.history.find((h) => h.name === job.name && h.status === 'Not checked')
    if (row) row.status = label
    state.counts.unknownScans = Math.max(0, state.counts.unknownScans)
    return json({ id, status: 'complete', verdict: result.verdict, result: result.result, hash: result.hash })
  }

  if (path === '/api/password/check' && method === 'POST') {
    await delay(300)
    const result = passwordVerdict((body && body.password) || '')
    pushHistory('Password', 'k-anonymity lookup', result.breached ? 'Malicious' : 'Safe', result.breached ? 1 : 0)
    state.counts.passwordsChecked += 1
    return result
  }

  if (path === '/api/2fa/status' && method === 'GET') {
    const locked = state.twoFactorLockedUntil && new Date(state.twoFactorLockedUntil).getTime() > Date.now()
    return {
      twoFactorEnabled: state.twoFactorEnabled,
      twoFactorVerified: state.twoFactorVerified,
      backupCodesRemaining: state.twoFactorBackupCodes.length,
      failedAttempts: state.twoFactorFailedAttempts,
      lockedUntil: locked ? state.twoFactorLockedUntil : null,
      promptDismissedAt: state.twoFactorPromptDismissedAt,
      shouldPrompt: !state.twoFactorEnabled && !state.twoFactorPromptDismissedAt,
    }
  }

  if (path === '/api/2fa/dismiss-prompt' && method === 'POST') {
    await delay(150)
    if (!state.twoFactorPromptDismissedAt) {
      state.twoFactorPromptDismissedAt = new Date().toISOString()
      writeFlag('hawkeye_mock_2fa_dismissed', state.twoFactorPromptDismissedAt)
    }
    return { dismissed: true, promptDismissedAt: state.twoFactorPromptDismissedAt, shouldPrompt: false }
  }

  if (path === '/api/2fa/initiate' && method === 'POST') {
    await delay(300)
    const codes = backupCodes()
    state.twoFactorBackupCodes = codes
    const label = `HawkEye%20Security:${encodeURIComponent('granth@example.com')}`
    return {
      qrCode: mockQr(),
      otpauthUrl: `otpauth://totp/${label}?secret=${MOCK_2FA_SECRET}&issuer=HawkEye%20Security&algorithm=SHA1&digits=6&period=30`,
      secret: MOCK_2FA_SECRET,
      issuer: 'HawkEye Security',
      account: 'granth@example.com',
      backupCodes: codes,
    }
  }

  if (path === '/api/2fa/verify' && method === 'POST') {
    await delay(300)
    const code = String((body && body.token) || '').trim()
    if (code === '000000') return json({ error: 'Invalid verification code' }, 400)
    state.twoFactorEnabled = true
    state.twoFactorVerified = true
    state.twoFactorFailedAttempts = 0
    writeFlag('hawkeye_mock_2fa_enabled', '1')
    return { message: '2FA enabled successfully', backupCodes: state.twoFactorBackupCodes }
  }

  if (path === '/api/2fa/disable' && method === 'POST') {
    await delay(200)
    const password = (body && body.password) || ''
    const code = String((body && body.token) || '').trim()
    if (!password) return json({ error: 'Password is required' }, 400)
    if (password === 'wrong') return json({ error: 'Invalid password' }, 401)
    if (!code) return json({ error: 'Enter the 6-digit code from your authenticator app', code: 'TWO_FACTOR_CODE_REQUIRED' }, 400)
    if (!(body && body.useBackupCode) && code === '000000') return json({ error: 'Invalid verification code', code: 'TWO_FACTOR_CODE_REQUIRED' }, 400)
    state.twoFactorEnabled = false
    state.twoFactorVerified = false
    state.twoFactorBackupCodes = []
    writeFlag('hawkeye_mock_2fa_enabled', null)
    return { message: '2FA disabled successfully' }
  }

  if (path === '/api/2fa/regenerate-codes' && method === 'POST') {
    await delay(200)
    const password = (body && body.password) || ''
    const code = String((body && body.token) || '').trim()
    if (!password) return json({ error: 'Password is required' }, 400)
    if (!code) return json({ error: 'Enter the 6-digit code from your authenticator app', code: 'TWO_FACTOR_CODE_REQUIRED' }, 400)
    const codes = backupCodes()
    state.twoFactorBackupCodes = codes
    return { backupCodes: codes, message: 'Backup codes regenerated successfully' }
  }

  // Mirrors the server: a locked account, a per-address limiter, wrong codes with
  // an attempt count, and single-use backup codes. In the preview 000000 is
  // always wrong and any other six digits work.
  if (path === '/api/2fa/verify-login' && method === 'POST') {
    await delay(250)
    const code = String((body && body.token) || '').trim()
    const useBackupCode = Boolean(body && body.useBackupCode)
    const lockedUntil = state.twoFactorLockedUntil ? new Date(state.twoFactorLockedUntil).getTime() : 0

    if (lockedUntil > Date.now()) {
      return json(
        {
          error: `Too many incorrect codes. Try again in ${Math.max(1, Math.ceil((lockedUntil - Date.now()) / 60000))} minute.`,
          code: 'TWO_FACTOR_LOCKED',
          lockedUntil: state.twoFactorLockedUntil,
          retryAfterSeconds: Math.ceil((lockedUntil - Date.now()) / 1000),
        },
        429,
      )
    }
    if (state.twoFactorLockedUntil && lockedUntil <= Date.now()) {
      state.twoFactorLockedUntil = null
      state.twoFactorFailedAttempts = 0
    }

    const valid = useBackupCode
      ? state.twoFactorBackupCodes.includes(code.toUpperCase())
      : code.length === 6 && code !== '000000'

    if (!valid) {
      state.twoFactorFailedAttempts += 1
      if (state.twoFactorFailedAttempts >= MOCK_2FA_MAX_ATTEMPTS) {
        state.twoFactorLockedUntil = new Date(Date.now() + MOCK_2FA_LOCK_MS).toISOString()
        return json(
          {
            error: 'Too many incorrect codes. Try again in 1 minute.',
            code: 'TWO_FACTOR_LOCKED',
            lockedUntil: state.twoFactorLockedUntil,
            retryAfterSeconds: Math.round(MOCK_2FA_LOCK_MS / 1000),
          },
          429,
        )
      }
      return json(
        {
          error: useBackupCode ? 'That backup code is not valid' : 'Invalid verification code',
          attemptsRemaining: MOCK_2FA_MAX_ATTEMPTS - state.twoFactorFailedAttempts,
        },
        401,
      )
    }

    if (useBackupCode) state.twoFactorBackupCodes = state.twoFactorBackupCodes.filter((c) => c !== code.toUpperCase())
    state.twoFactorFailedAttempts = 0
    state.twoFactorLockedUntil = null
    return {
      token: 'mock.jwt.token',
      user: { email: 'granth@example.com', name: 'Granth' },
      usedBackupCode: useBackupCode,
      backupCodesRemaining: state.twoFactorBackupCodes.length,
    }
  }

  if (path === '/api/auth/login' && method === 'POST') {
    await delay(300)
    const email = String((body && body.email) || '').trim().toLowerCase()
    const password = (body && body.password) || ''
    if (!email || !password) return json({ error: 'Email and password are required' }, 400)
    if (MOCK_UNVERIFIED.has(email)) {
      return json(
        {
          error: 'Verify your email address before signing in. We sent you a code.',
          code: 'EMAIL_NOT_VERIFIED',
          email,
        },
        403,
      )
    }
    if (password === '2fa') return { requiresTwoFactor: true, userId: 'mock-user-id' }
    // The real server rejects a wrong password; the preview needs the same state
    // to be reachable, so anything shorter than the minimum is refused.
    if (password.length < 8) return json({ error: 'Invalid credentials' }, 400)
    return { token: 'mock.jwt.token', user: { email, name: email.split('@')[0] } }
  }

  if (path === '/api/auth/verify-email' && method === 'POST') {
    await delay(350)
    const email = String((body && body.email) || '').trim().toLowerCase()
    const code = String((body && body.code) || '').trim()
    if (!email || !code) return json({ error: 'Email and code are required.', code: 'OTP_REQUIRED' }, 400)
    // In the preview every address behaves like a fresh signup, so the wrong-code
    // and lockout paths can be tried without registering first.
    if (!MOCK_UNVERIFIED.has(email)) MOCK_UNVERIFIED.set(email, { attempts: 0, lastSentAt: Date.now() })
    const entry = MOCK_UNVERIFIED.get(email)
    if (entry.attempts >= 5) {
      MOCK_UNVERIFIED.delete(email)
      return json({ error: 'Too many incorrect codes. Request a new one.', code: 'OTP_LOCKED' }, 429)
    }
    if (code !== MOCK_OTP) {
      entry.attempts += 1
      const remaining = Math.max(0, 5 - entry.attempts)
      if (remaining === 0) {
        MOCK_UNVERIFIED.delete(email)
        return json({ error: 'Too many incorrect codes. Request a new one.', code: 'OTP_LOCKED', attemptsRemaining: 0 }, 429)
      }
      return json(
        { error: `That code is not valid. ${remaining} attempt${remaining === 1 ? '' : 's'} left.`, code: 'OTP_INVALID', attemptsRemaining: remaining },
        400,
      )
    }
    MOCK_UNVERIFIED.delete(email)
    return {
      verified: true,
      message: 'Email verified. You are signed in.',
      token: 'mock.jwt.token',
      user: { email, name: email.split('@')[0] },
    }
  }

  if (path === '/api/auth/resend-otp' && method === 'POST') {
    await delay(250)
    const email = String((body && body.email) || '').trim().toLowerCase()
    if (!email) return json({ error: 'Email is required.', code: 'OTP_REQUIRED' }, 400)
    const entry = MOCK_UNVERIFIED.get(email)
    if (!entry) {
      return { message: 'If that account needs verification, a new code has been sent.', retryAfterSeconds: 60 }
    }
    const waited = Math.floor((Date.now() - entry.lastSentAt) / 1000)
    if (waited < 60) {
      return json(
        { error: `Wait ${60 - waited} seconds before requesting another code.`, code: 'OTP_COOLDOWN', retryAfterSeconds: 60 - waited },
        429,
      )
    }
    entry.lastSentAt = Date.now()
    entry.attempts = 0
    return { message: 'A new code has been sent.', emailSent: true, retryAfterSeconds: 60 }
  }
  if (path === '/api/auth/register' && method === 'POST') {
    await delay(300)
    const email = String((body && body.email) || '').trim().toLowerCase()
    const password = String((body && body.password) || '')
    // Same rules the server applies, so the preview shows the real messages.
    if (!email) return json({ error: 'Name, email and password are required.' }, 400)
    if (password.length < 8) {
      return json({ error: 'Password must be at least 8 characters.', code: 'WEAK_PASSWORD' }, 400)
    }
    if (MOCK_ACCOUNTS.has(email) || email === 'granth@example.com') {
      return json({ error: 'An account with this email already exists. Sign in instead.', code: 'EMAIL_TAKEN' }, 409)
    }
    MOCK_ACCOUNTS.add(email)
    MOCK_UNVERIFIED.set(email, { attempts: 0, lastSentAt: Date.now() })
    return {
      message: 'Account created. Check your email for the verification code.',
      id: `mock-user-${Date.now()}`,
      email,
      verificationPending: true,
      emailSent: true,
      codeLength: 6,
      expiresInSeconds: 600,
    }
  }
  if (path === '/api/auth/google' && method === 'POST') {
    await delay(300)
    return { token: 'mock.jwt.token', user: { email: 'granth@example.com' } }
  }

  return json({ error: 'Not found', path }, 404)
}

if (FLAG && !window.__hawkeyeMockInstalled) {
  window.__hawkeyeMockInstalled = true

  const realFetch = window.fetch.bind(window)

  window.fetch = async (input, init = {}) => {
    const rawUrl = typeof input === 'string' ? input : input && input.url ? input.url : String(input)
    // The query string is kept: the feed lookup passes its value there.
    const path = rawUrl.replace(/^https?:\/\/[^/]+/i, '').split('#')[0]
    if (!path.startsWith('/api/')) return realFetch(input, init)

    const method = (init.method || (input && input.method) || 'GET').toUpperCase()
    try {
      const body = await route(path, method, init)
      if (body instanceof Response) return body
      return json(body)
    } catch (error) {
      return json({ error: error.message || 'Mock API error' }, 500)
    }
  }

  // The preview starts signed out, at the landing: the same one way in the real
  // app has. Sign up with any address and the code 123456, or sign in with any
  // address and password.
  console.info(
    '%cHawkEye preview%c every /api call is answered by in-browser mock data. Nothing is scanned.',
    'background:#4ade80;color:#0a0c0f;padding:2px 6px;border-radius:3px;font-weight:600',
    'color:#8b95a3',
  )
}

export default FLAG
