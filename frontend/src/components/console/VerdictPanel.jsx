import React, { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { YaraPanel, ClamavPanel, DocumentPanel, DomainPanel, ChainPanel, ArchivePanel } from './EnginePanels'
import { formatFullStamp, typeLabel } from '../../lib/scans'

/* Verdict → pill class. The app's own verdict vocabulary is
   safe | suspicious | malicious | unknown, plus the breach states the
   password check uses. */
export const verdictPill = (verdict) => {
  switch (String(verdict || '').toLowerCase()) {
    case 'malicious':
    case 'breached':
    case 'compromised':
    case 'threat-found':
      return 'pill pill-malicious'
    case 'suspicious':
      return 'pill pill-suspicious'
    case 'safe':
    case 'clean':
    case 'not-breached':
      return 'pill pill-safe'
    default:
      return 'pill pill-unknown'
  }
}

const stamp = (date) => {
  if (!date) return ''
  const d = new Date(date)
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

const hostOf = (target) => {
  try {
    return new URL(target).host
  } catch {
    return target || '—'
  }
}

const KV = ({ label, value, tone = 'text-ink-200' }) => (
  <div className="flex items-baseline justify-end gap-3">
    <span className="label-mono">{label}</span>
    <span className={`font-mono text-[11.5px] ${tone} truncate max-w-[220px]`}>{value}</span>
  </div>
)

const Block = ({ title, children, footer }) => (
  <div className="panel-sunken p-3">
    <p className="label-mono mb-2">{title}</p>
    {children}
    {footer}
  </div>
)

const SplitBar = ({ malicious, suspicious, clean }) => {
  const total = malicious + suspicious + clean
  const pct = (n) => (total > 0 ? (n / total) * 100 : 0)
  return (
    <div className="h-[6px] w-full rounded-full overflow-hidden bg-ink-800 flex" role="img" aria-label={`${malicious} malicious, ${suspicious} suspicious, ${clean} clean`}>
      <span className="h-full bg-red-500" style={{ width: `${pct(malicious)}%` }} />
      <span className="h-full bg-yellow-400" style={{ width: `${pct(suspicious)}%` }} />
      <span className="h-full bg-accent-500" style={{ width: `${pct(clean)}%` }} />
    </div>
  )
}


/* -------------------------------------------------------------- */
/* Local heuristic analysis                                       */
/* -------------------------------------------------------------- */

const scoreTone = (score) =>
  score >= 80 ? 'text-red-300' : score >= 40 ? 'text-yellow-300' : score > 0 ? 'text-ink-200' : 'text-accent-400'

const scoreColour = (score) =>
  score >= 80 ? '#ef4444' : score >= 40 ? '#facc15' : score > 0 ? '#9ca3af' : '#22c55e'

const DISAGREEMENT = {
  'heuristics-only':
    'The local analysis is more worried than VirusTotal. That gap is worth a look: the engines may not have seen this sample yet.',
  'vt-only':
    'VirusTotal flags this while the local checks found nothing unusual. Engine detections can come from reputation, not just the bytes.',
}

/**
 * The local score, kept deliberately separate from the engine split. When the
 * two disagree the panel says so instead of averaging them into one number that
 * hides the disagreement.
 */
function HeuristicsPanel({ result }) {
  const h = result.heuristics
  if (!h) return null
  const signals = h.signals || []
  const score = Number(h.score || 0)

  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">Local analysis · heuristics</p>
        <p className="font-mono text-[11px] text-ink-300">
          <span className={`num font-semibold ${scoreTone(score)}`}>{score}</span> / 100
        </p>
      </div>

      <p className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500 mt-1.5 leading-relaxed">
        {h.summary || (signals.length ? `${signals.length} signals` : 'no signals fired')}
        {h.verdict === 'malicious' ? ' · flagged without the engines' : ''}
      </p>
      <div
        className="mt-1 w-full rounded-full bg-ink-800 overflow-hidden"
        style={{ height: 4 }}
        role="img"
        aria-label={`Local heuristic score ${score} of 100`}
      >
        <span className="block" style={{ height: 4, width: `${Math.max(score ? 4 : 0, score)}%`, background: scoreColour(score) }} />
      </div>

      {signals.length > 0 ? (
        <ul className="mt-3 space-y-2">
          {signals.map((s) => (
            <li key={s.id} className="flex items-start gap-2">
              <span className="mt-[5px] w-1.5 h-1.5 rounded-full bg-yellow-400 shrink-0" aria-hidden="true" />
              <div className="min-w-0">
                <p className="text-[11.5px] text-ink-100">
                  {s.label}
                  <span className="ml-1.5 font-mono text-[10px] text-ink-500">+{s.weight}</span>
                </p>
                <p className="text-[11px] text-ink-400 leading-snug">{s.detail}</p>
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[11.5px] text-ink-400">
          Nothing suspicious in the bytes. That is not the same as clean - only the engines can clear a file.
        </p>
      )}

      {result.disagreement && DISAGREEMENT[result.disagreement] && (
        <p className="mt-3 border-l-2 border-yellow-400/60 pl-2 text-[11px] text-yellow-200/90">
          {DISAGREEMENT[result.disagreement]}
        </p>
      )}
    </div>
  )
}

/* Engine state when it is not a plain detection count: named, not implied. */
function Warnings({ result }) {
  const warnings = result.warnings || []
  if (!warnings.length) return null
  return (
    <ul className="mt-3 space-y-1">
      {warnings.map((w) => (
        <li key={w} className="text-[11px] text-yellow-200/90 border-l-2 border-yellow-400/50 pl-2">
          {w}
        </li>
      ))}
    </ul>
  )
}

/* -------------------------------------------------------------- */
/* URL scan                                                       */
/* -------------------------------------------------------------- */
function UrlVerdict({ result, target }) {
  const verdict = String(result.verdict || 'unknown').toLowerCase()
  const sb = result.safeBrowsing || 'unknown'
  const stats = result.stats || {}
  const malicious = stats.malicious || 0
  const suspicious = stats.suspicious || 0
  const clean = (stats.harmless || 0) + (stats.undetected || 0)
  const engines = malicious + suspicious + clean + (stats.timeout || 0)

  const headline =
    verdict === 'malicious'
      ? sb === 'threat-found'
        ? 'Do not visit this URL'
        : 'VirusTotal flags this URL'
      : verdict === 'suspicious'
      ? 'Treat this URL with caution'
      : verdict === 'safe'
      ? 'No threats found for this URL'
      : 'Scan incomplete'

  const subline =
    verdict === 'malicious'
      ? `${sb === 'threat-found' ? 'Google Safe Browsing matched this URL.' : 'VirusTotal reported detections.'}${
          engines ? ` ${malicious} of ${engines} engines flagged it.` : ''
        }`
      : verdict === 'suspicious'
      ? `${suspicious} engine${suspicious === 1 ? '' : 's'} returned a suspicious result. Nothing confirmed malicious.`
      : verdict === 'safe'
      ? `Safe Browsing returned no match${engines ? ` and ${clean} of ${engines} engines were clean` : ''}.`
      : 'One or more sources were unavailable, so no verdict could be reached.'

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <span className={verdictPill(verdict)}>{verdict === 'unknown' ? 'unknown' : verdict}</span>
        <div className="space-y-[3px] min-w-[220px]">
          <KV label="host" value={hostOf(target)} />
          <KV
            label="safe browsing"
            value={sb === 'not-configured' ? 'not configured' : sb === 'threat-found' ? 'threat match' : 'clean'}
            tone={sb === 'threat-found' ? 'text-red-300' : sb === 'clean' ? 'text-accent-400' : 'text-ink-400'}
          />
          <KV
            label="virustotal"
            value={
              result.virusTotal === 'not-configured'
                ? 'not configured'
                : engines
                ? `${malicious} / ${engines} engines`
                : result.virusTotal || 'n/a'
            }
            tone={malicious > 0 ? 'text-red-300' : 'text-accent-400'}
          />
        </div>
      </div>

      <div className="mt-3">
        <h2 className="text-[21px] leading-tight font-semibold text-white">{headline}</h2>
        <p className="text-[12.5px] text-ink-300 mt-1">{subline}</p>
      </div>

      <div className="grid sm:grid-cols-2 gap-3 mt-4">
        <Block
          title="Google Safe Browsing"
          footer={
            <p className="font-mono text-[10px] text-ink-500 mt-2 uppercase tracking-[0.08em]">url · any platform · 4 threat types</p>
          }
        >
          <p
            className={`text-[15px] font-semibold ${
              sb === 'threat-found' ? 'text-red-300' : sb === 'clean' ? 'text-accent-400' : 'text-ink-300'
            }`}
          >
            {sb === 'threat-found' ? 'Threat match' : sb === 'clean' ? 'Clean' : 'Not configured'}
          </p>
          <p className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-ink-400 mt-1">
            {sb === 'threat-found'
              ? 'malware · social engineering · unwanted software'
              : sb === 'clean'
              ? 'no match across 4 threat types'
              : 'set GOOGLE_API_KEY on the server'}
          </p>
        </Block>

        <Block
          title="VirusTotal · URL"
          footer={
            <div className="mt-2 space-y-2">
              <SplitBar malicious={malicious} suspicious={suspicious} clean={clean} />
              <div className="flex items-center gap-3 font-mono text-[10px] text-ink-400">
                <span className="flex items-center gap-1.5"><span className="dot bg-red-500" />{malicious} malicious</span>
                <span className="flex items-center gap-1.5"><span className="dot bg-yellow-400" />{suspicious} suspicious</span>
                <span className="flex items-center gap-1.5"><span className="dot bg-accent-500" />{clean} clean</span>
              </div>
            </div>
          }
        >
          <p className="text-[15px] font-semibold text-ink-100 num">
            {engines ? `${malicious} / ${engines} engines` : 'No engine data'}
          </p>
          <p className="font-mono text-[10.5px] uppercase tracking-[0.08em] text-ink-400 mt-1">
            {engines ? 'last analysis from the scan' : 'no analysis returned'}
          </p>
        </Block>
      </div>

      {engines > 0 && (
        <div className="mt-3 panel-sunken p-3">
          <p className="label-mono mb-2">Detection breakdown</p>
          <ul className="space-y-1">
            {[
              ['malicious', stats.malicious || 0, 'bg-red-500'],
              ['suspicious', stats.suspicious || 0, 'bg-yellow-400'],
              ['harmless', stats.harmless || 0, 'bg-accent-600'],
              ['undetected', stats.undetected || 0, 'bg-accent-500'],
              ['timeout', stats.timeout || 0, 'bg-ink-500'],
            ].map(([label, value, tone]) => (
              <li key={label} className="flex items-center gap-3 font-mono text-[11px]">
                <span className="text-ink-400 w-[86px] shrink-0">{label}</span>
                <span className="flex-1 h-[4px] rounded-full bg-ink-800 overflow-hidden">
                  <span className={`block h-full ${tone}`} style={{ width: `${(value / engines) * 100}%` }} />
                </span>
                <span className="text-ink-100 w-[34px] text-right num">{value}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <ChainPanel redirects={result.redirects} />
      <DomainPanel result={result} />
      <HeuristicsPanel result={result} />
      <Warnings result={result} />
    </>
  )
}

/* -------------------------------------------------------------- */
/* File scan                                                      */
/* -------------------------------------------------------------- */
function FileVerdict({ result, target }) {
  const verdict = String(result.verdict || 'unknown').toLowerCase()
  // With no engine answer there is no analysis object at all; the local block
  // below is then the whole story, so the engine parts render empty.
  const attrs = result?.result?.data?.attributes
  const stats = attrs?.last_analysis_stats || attrs?.stats || {}
  const malicious = stats.malicious || 0
  const suspicious = stats.suspicious || 0
  const clean = stats.undetected || 0
  const engines = malicious + suspicious + clean + (stats.harmless || 0)

  const detections = Object.entries(attrs?.last_analysis || {})
    .filter(([, v]) => v?.category === 'malicious' || v?.category === 'suspicious')
    .slice(0, 6)

  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <span className={verdictPill(verdict)}>{verdict}</span>
        <div className="space-y-[3px] min-w-[220px]">
          <KV label="file" value={target} />
          <KV label="sha-256" value={result.hash ? `${result.hash.slice(0, 16)}…` : '—'} />
          <KV
            label="virustotal"
            value={
              engines
                ? `${malicious} / ${engines} engines`
                : result.virusTotal === 'not-configured'
                ? 'not configured'
                : result.virusTotal === 'rate-limited'
                ? 'rate limited'
                : result.virusTotal === 'unavailable'
                ? 'unreachable'
                : 'no data'
            }
            tone={malicious > 0 ? 'text-red-300' : engines ? 'text-accent-400' : 'text-yellow-300'}
          />
        </div>
      </div>

      <div className="mt-3">
        <h2 className="text-[21px] leading-tight font-semibold text-white">
          {verdict === 'malicious'
            ? 'Do not open this file'
            : verdict === 'suspicious'
            ? 'Treat this file as untrusted'
            : verdict === 'safe'
            ? 'No engine flagged this file'
            : 'Scan incomplete'}
        </h2>
        <p className="text-[12.5px] text-ink-300 mt-1">
          {engines
            ? `${malicious} of ${engines} engines reported this file as malicious${suspicious ? `, ${suspicious} as suspicious` : ''}.`
            : result.heuristics && result.heuristics.score >= 40
            ? `No engine answered, so this verdict is the local analysis alone (${result.heuristics.score}/100).`
            : 'VirusTotal returned no analysis for this file.'}
        </p>
      </div>

      <div className="grid sm:grid-cols-2 gap-3 mt-4">
        <Block
          title="Engine split"
          footer={
            <div className="mt-2 space-y-2">
              <SplitBar malicious={malicious} suspicious={suspicious} clean={clean} />
              <div className="flex items-center gap-3 font-mono text-[10px] text-ink-400">
                <span className="flex items-center gap-1.5"><span className="dot bg-red-500" />{malicious} malicious</span>
                <span className="flex items-center gap-1.5"><span className="dot bg-yellow-400" />{suspicious} suspicious</span>
                <span className="flex items-center gap-1.5"><span className="dot bg-accent-500" />{clean} clean</span>
              </div>
            </div>
          }
        >
          <p className="text-[15px] font-semibold text-ink-100 num">
            {engines ? `${malicious} / ${engines} engines` : 'No engine data'}
          </p>
        </Block>

        <Block title="Detections">
          {detections.length > 0 ? (
            <ul className="space-y-1">
              {detections.map(([engine, data]) => (
                <li key={engine} className="flex items-center justify-between gap-3 font-mono text-[11px]">
                  <span className="text-ink-200 truncate">{engine}</span>
                  <span className="text-red-300 truncate">{data.result}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="font-mono text-[11px] text-ink-400">No per-engine detections reported.</p>
          )}
        </Block>
      </div>

      <div className="grid sm:grid-cols-2 gap-3">
        <YaraPanel engines={result.engines} />
        <ClamavPanel engines={result.engines} />
      </div>
      <ArchivePanel archive={result.archive || result.engines?.archive} />
      <DocumentPanel result={result} />
      <HeuristicsPanel result={result} />
      <Warnings result={result} />
    </>
  )
}

/* -------------------------------------------------------------- */
/* Password check                                                 */
/* -------------------------------------------------------------- */
function PasswordVerdict({ result }) {
  const breached = Boolean(result.breached)
  const count = result.breachCount ?? result.count ?? 0
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-4">
        <span className={verdictPill(breached ? 'breached' : 'safe')}>{breached ? 'breached' : 'not breached'}</span>
        <div className="space-y-[3px] min-w-[220px]">
          <KV label="source" value="pwned passwords · k-anonymity" />
          <KV label="appearances" value={String(count)} tone={breached ? 'text-red-300' : 'text-accent-400'} />
          {result.severity && <KV label="severity" value={String(result.severity)} />}
        </div>
      </div>

      <div className="mt-3">
        <h2 className="text-[21px] leading-tight font-semibold text-white">
          {breached ? `Found in ${count} breach${count === 1 ? '' : 'es'}` : 'Not found in any known breach'}
        </h2>
        <p className="text-[12.5px] text-ink-300 mt-1">
          {result.message ||
            (breached
              ? 'Change this password everywhere it is used.'
              : 'This password did not appear in the Pwned Passwords corpus.')}
        </p>
      </div>

      {Array.isArray(result.recommendations) && result.recommendations.length > 0 && (
        <div className="mt-4">
          <Block title="Recommendations">
            <ul className="space-y-1">
              {result.recommendations.slice(0, 4).map((rec, i) => (
                <li key={i} className="text-[12px] text-ink-300 flex gap-2">
                  <span className="text-accent-500">›</span>
                  <span>{typeof rec === 'string' ? rec : rec?.text}</span>
                </li>
              ))}
            </ul>
          </Block>
        </div>
      )}
    </>
  )
}

/* -------------------------------------------------------------- */
/* Email breach check                                             */
/* -------------------------------------------------------------- */
const TITLES = {
  url: 'Verdict · URL analysis',
  file: 'Verdict · file analysis',
  password: 'Verdict · password check',
}


/* A live seconds counter, so the wait visibly moves between checks instead of
   looking frozen. Resets when the scan stops. */
function useElapsed(active) {
  const [seconds, setSeconds] = useState(0)
  useEffect(() => {
    if (!active) {
      setSeconds(0)
      return undefined
    }
    const id = setInterval(() => setSeconds((n) => n + 1), 1000)
    return () => clearInterval(id)
  }, [active])
  return seconds
}

const clock = (seconds) => {
  const m = Math.floor(seconds / 60)
  const s = seconds % 60
  return `${m}:${String(s).padStart(2, '0')}`
}

const STAGE_COPY = {
  uploading: {
    title: 'Uploading to VirusTotal',
    body: 'Sending the file so it can be analysed. This part takes a second or two.',
  },
  analysing: {
    title: 'VirusTotal is analysing it',
    body: 'A file VirusTotal has never seen before usually takes 30 seconds to a few minutes. The checks below update as it goes.',
  },
  waiting: {
    title: 'Waiting for the next check',
    body: 'The last check did not come back. Retrying - the analysis keeps running on VirusTotal either way.',
  },
}

/* The scan in progress: which stage, how long, and how many checks have run. */
function ScanProgress({ stage, elapsed }) {
  const copy = STAGE_COPY[stage?.stage] || STAGE_COPY.uploading
  const attempt = stage?.attempt || 0
  const max = stage?.maxAttempts || 15
  const pct = Math.min(100, (attempt / max) * 100)
  return (
    <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center gap-3" role="status" aria-live="polite">
      <div className="animate-spin rounded-full h-7 w-7 border-t-2 border-b-2 border-accent-500" aria-hidden="true" />
      <p className="text-[13px] text-ink-100">{copy.title}</p>
      <p className="text-[11.5px] text-ink-400 max-w-[320px]">{copy.body}</p>

      <div className="w-[220px] max-w-full">
        <div className="h-[4px] w-full rounded-full bg-ink-800 overflow-hidden">
          <span className="block h-full bg-accent-500 transition-all duration-500" style={{ width: `${Math.max(6, pct)}%` }} />
        </div>
        <div className="mt-2 flex items-center justify-between font-mono text-[10.5px] text-ink-400">
          <span>{clock(elapsed)} elapsed</span>
          <span>
            check {attempt}/{max}
          </span>
        </div>
      </div>
    </div>
  )
}

/* Which scan is on screen when it is a restored one, and that it is not live.
   Sits inside the panel so it travels with the verdict it describes. */
function RestoredNote({ scan }) {
  return (
    <div className="px-4 pt-3">
      <div className="panel-sunken px-3 py-2">
        <div className="flex flex-wrap items-baseline gap-x-2 gap-y-1">
          <span className="font-mono text-[9px] uppercase tracking-[0.1em] text-ink-300 border border-line-strong bg-ink-800 rounded px-1.5 py-[1px]">
            last scan
          </span>
          <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500">{typeLabel(scan)}</span>
          <span className="font-mono text-[10.5px] text-ink-200 break-all">{scan.target}</span>
        </div>
        <div className="mt-1 flex flex-wrap items-baseline gap-x-2 gap-y-[2px]">
          <span className="font-mono text-[10.5px] text-ink-400">{formatFullStamp(scan.createdAt)}</span>
          <span className="text-[10.5px] text-ink-400">not a live result, run a scan above to replace it</span>
          <Link
            to={`/scans/${scan.id}`}
            className="ml-auto font-mono text-[9.5px] uppercase tracking-[0.1em] text-accent-500 hover:text-accent-400"
          >
            full report →
          </Link>
        </div>
      </div>
    </div>
  )
}

/* The small line in the panel header: which state the panel is in, and for a
   finished scan when it ran and how long it took. A restored scan already says
   when it ran in its own line below, so the header keeps only the duration. */
function metaText({ scan, scanning, stage, pending, error }) {
  if (scanning) return stage?.stage === 'uploading' || !stage ? 'uploading' : `analysing · check ${stage.attempt || 0}`
  if (pending) return 'still analysing'
  if (error) return 'failed'
  if (!scan) return 'idle'
  const duration = scan.durationMs != null ? `${(scan.durationMs / 1000).toFixed(1)}s` : ''
  if (scan.restored) return duration || 'last scan'
  return `${stamp(scan.at)}${duration ? ` · ${duration}` : ''}`
}

export default function VerdictPanel({
  scan,
  loading = false,
  idle = false,
  scanning = false,
  stage = null,
  pending = null,
  error = null,
  scanType = 'url',
  onRetry = null,
}) {
  const elapsed = useElapsed(scanning)
  return (
    <section className="panel flex flex-col" aria-label="Scan verdict">
      <div className="panel-head">
        <h2 className="panel-title">{scan ? TITLES[scan.type] : 'Verdict'}</h2>
        <span className="panel-meta">{metaText({ scan, scanning, stage, pending, error })}</span>
      </div>

      {scan?.restored && <RestoredNote scan={scan} />}

      <div className="p-4 flex-1">
        {scanning ? (
          <ScanProgress stage={stage || { stage: scanType === 'file' ? 'uploading' : 'analysing' }} elapsed={elapsed} />
        ) : pending ? (
          <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center gap-3" role="status" aria-live="polite">
            <div className="w-9 h-9 rounded-md border border-line-strong bg-ink-850 flex items-center justify-center">
              <svg className="w-4 h-4 text-ink-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
                <circle cx="12" cy="12" r="9" strokeLinecap="round" strokeDasharray="3 3" />
                <path d="M12 7v5l3 2" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <p className="text-[13px] text-ink-100">Still analysing</p>
            <p className="text-[11.5px] text-ink-300 max-w-[320px]">
              {pending.message || 'The scanners are still working on this one. It is saved in your scan history and will show as Not checked until it finishes.'}
            </p>
            <div className="flex flex-wrap items-center justify-center gap-2">
              {onRetry && (
                <button type="button" onClick={onRetry} className="btn-accent px-3 py-1.5 font-mono text-[11px] tracking-[0.08em]">
                  SCAN AGAIN
                </button>
              )}
              <a href="#scan-history" className="btn-ghost px-3 py-1.5 font-mono text-[11px] tracking-[0.08em]">
                VIEW HISTORY
              </a>
            </div>
          </div>
        ) : error ? (
          <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center gap-3" role="alert">
            <div className="w-9 h-9 rounded-md border border-red-500/40 bg-red-500/10 flex items-center justify-center">
              <svg className="w-4 h-4 text-red-300" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} aria-hidden="true">
                <path d="M12 8v5M12 16.5v.5" strokeLinecap="round" />
                <circle cx="12" cy="12" r="9" />
              </svg>
            </div>
            <p className="text-[13px] text-ink-100">Scan failed</p>
            <p className="text-[11.5px] text-ink-300 max-w-[340px]">{error}</p>
            {onRetry && (
              <button type="button" onClick={onRetry} className="btn-accent px-3 py-1.5 font-mono text-[11px] tracking-[0.08em]">
                TRY AGAIN
              </button>
            )}
          </div>
        ) : !scan && loading ? (
          <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center gap-2" role="status" aria-live="polite">
            <div className="animate-spin rounded-full h-5 w-5 border-t-2 border-b-2 border-ink-500" aria-hidden="true" />
            <p className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-ink-500">loading your last scan…</p>
          </div>
        ) : !scan ? (
          <div className="h-full min-h-[260px] flex flex-col items-center justify-center text-center gap-2">
            <div className="w-9 h-9 rounded-md border border-line-strong bg-ink-850 flex items-center justify-center">
              <svg className="w-4 h-4 text-ink-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
                <path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <p className="text-[13px] text-ink-200">No active scan</p>
            <p className="text-[11.5px] text-ink-400 max-w-[280px]">
              Paste a URL above and run a scan. The verdict, Safe Browsing match and engine split land here.
            </p>
          </div>
        ) : scan.type === 'url' ? (
          <UrlVerdict result={scan.result} target={scan.target} />
        ) : scan.type === 'file' ? (
          <FileVerdict result={scan.result} target={scan.target} />
        ) : (
          <PasswordVerdict result={scan.result} />
        )}
      </div>
    </section>
  )
}
