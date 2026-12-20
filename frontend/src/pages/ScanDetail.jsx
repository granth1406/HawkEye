import React, { useEffect, useMemo, useState } from 'react'
import { Link, Navigate, useParams } from 'react-router-dom'
import AppShell from '../components/AppShell'
import { getSessionUser, hasSession } from '../lib/api'
import {
  buildEngineRows,
  buildTimeline,
  enginesLabel,
  fetchScan,
  formatDuration,
  formatFullStamp,
  typeLabel,
  verdictLabel,
  verdictPillClass,
} from '../lib/scans'

/* One scan, in full: the verdict and why, every engine that answered, what ran
   and in what order, and the raw report for anyone who wants to check. */

const HEADLINE = {
  malicious: {
    url: 'Do not visit this URL',
    file: 'Do not open this file',
    password: 'This password is in a known breach',
    email: 'This address appears in a breach',
  },
  suspicious: {
    url: 'Treat this URL with caution',
    file: 'Treat this file as untrusted',
    password: 'Weak or reused password',
    email: 'Worth checking',
  },
  safe: {
    url: 'Nothing flagged this URL',
    file: 'No engine flagged this file',
    password: 'Not found in any known breach',
    email: 'Not found in any breach',
  },
  unknown: {
    url: 'No verdict was reached',
    file: 'No verdict was reached',
    password: 'Check did not finish',
    email: 'Check did not finish',
  },
}

const STATE_DOT = {
  ok: 'bg-accent-500',
  warn: 'bg-yellow-400',
  bad: 'bg-red-400',
  skip: 'bg-ink-600',
  unknown: 'bg-ink-500',
}

const CATEGORY_TONE = {
  malicious: 'text-red-300 border-red-500/40 bg-red-500/10',
  suspicious: 'text-yellow-200 border-yellow-400/40 bg-yellow-400/10',
  harmless: 'text-accent-400 border-accent-600/40 bg-accent-500/10',
  undetected: 'text-ink-300 border-line-strong bg-ink-800',
  unknown: 'text-ink-300 border-line-strong bg-ink-800',
  skipped: 'text-ink-400 border-line-strong bg-ink-800/60',
}

const Fact = ({ label, value, mono = true, title = '' }) => (
  <div className="flex items-baseline justify-between gap-3 py-[5px] border-b border-line-soft last:border-0">
    <span className="label-mono shrink-0">{label}</span>
    <span className={`text-[11.5px] text-ink-100 text-right break-all ${mono ? 'font-mono' : ''}`} title={title || String(value)}>
      {value}
    </span>
  </div>
)

function EnginesPanel({ scan, rows }) {
  const [showAll, setShowAll] = useState(false)
  const flagged = rows.filter((r) => r.category === 'malicious' || r.category === 'suspicious')
  const visible = showAll ? rows : rows.slice(0, 12)

  return (
    <section className="panel" aria-label="Per-engine detections">
      <div className="panel-head">
        <h2 className="panel-title">What each engine said</h2>
        <span className="panel-meta">
          {rows.length === 0 ? 'no engine data' : `${flagged.length} flagged · ${rows.length} listed`}
        </span>
      </div>

      {rows.length === 0 ? (
        <div className="px-4 py-8 text-center">
          <p className="text-[12.5px] text-ink-200">This report holds no per-engine answers</p>
          <p className="text-[11.5px] text-ink-400 mt-1 max-w-[420px] mx-auto">
            {scan.type === 'file'
              ? 'VirusTotal was not configured, or had not finished analysing the file, when this report was saved. The local analysis above is the whole answer for this scan.'
              : 'No engine returned a result for this scan. The verdict above comes from what did answer.'}
          </p>
        </div>
      ) : (
        <>
          <div className="hidden md:block overflow-x-auto">
            <table className="table-console">
              <caption className="sr-only">Engine, its category, and the signature or result it reported</caption>
              <thead>
                <tr>
                  <th className="w-[30%]">Engine</th>
                  <th className="w-[116px]">Category</th>
                  <th>Result</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((row) => (
                  <tr key={row.engine}>
                    <td className="font-mono text-[11.5px] text-ink-100">
                      {row.engine}
                      {row.local && (
                        <span className="ml-1.5 font-mono text-[8.5px] uppercase tracking-[0.08em] text-ink-500 border border-line-strong rounded px-1 py-[1px]">
                          local
                        </span>
                      )}
                    </td>
                    <td>
                      <span
                        className={`font-mono text-[9.5px] uppercase tracking-[0.08em] border rounded px-1.5 py-[1px] ${
                          CATEGORY_TONE[row.category] || CATEGORY_TONE.unknown
                        }`}
                      >
                        {row.category}
                      </span>
                    </td>
                    <td className="font-mono text-[11px] text-ink-300 break-all">{row.verdict || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {/* A phone gets the same rows as cards: an engine name and a signature
              do not survive being squeezed into three columns. */}
          <ul className="md:hidden divide-y divide-line-soft">
            {visible.map((row) => (
              <li key={`m-${row.engine}`} className="px-3 py-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[11.5px] text-ink-100 truncate">{row.engine}</span>
                  {row.local && (
                    <span className="font-mono text-[8.5px] uppercase tracking-[0.08em] text-ink-500 border border-line-strong rounded px-1 py-[1px]">
                      local
                    </span>
                  )}
                  <span
                    className={`ml-auto shrink-0 font-mono text-[9px] uppercase tracking-[0.08em] border rounded px-1.5 py-[1px] ${
                      CATEGORY_TONE[row.category] || CATEGORY_TONE.unknown
                    }`}
                  >
                    {row.category}
                  </span>
                </div>
                <p className="font-mono text-[10.5px] text-ink-400 mt-1 break-words">{row.verdict || '—'}</p>
              </li>
            ))}
          </ul>
          {rows.length > 12 && (
            <div className="border-t border-line px-4 py-2 text-center">
              <button
                type="button"
                onClick={() => setShowAll((v) => !v)}
                className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-accent-500 hover:text-accent-400"
              >
                {showAll ? 'show fewer' : `show all ${rows.length} engines`}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  )
}

function TimelinePanel({ steps, scan }) {
  return (
    <section className="panel" aria-label="What ran">
      <div className="panel-head">
        <h2 className="panel-title">What ran</h2>
        <span className="panel-meta">{formatDuration(scan.durationMs)}</span>
      </div>
      <ol className="px-4 py-3 space-y-3">
        {steps.map((step, i) => (
          <li key={`${step.label}-${i}`} className="relative pl-4">
            <span className={`absolute left-0 top-[5px] dot ${STATE_DOT[step.state] || STATE_DOT.unknown}`} />
            {i < steps.length - 1 && <span className="absolute left-[2px] top-[13px] bottom-[-10px] w-px bg-line" aria-hidden="true" />}
            <p className="text-[12px] text-ink-100 leading-tight">{step.label}</p>
            <p className="font-mono text-[10.5px] text-ink-400 leading-relaxed mt-0.5">{step.detail}</p>
          </li>
        ))}
        <li className="relative pl-4">
          <span className="absolute left-0 top-[5px] dot bg-ink-500" />
          <p className="text-[12px] text-ink-100 leading-tight">Report saved</p>
          <p className="font-mono text-[10.5px] text-ink-400 leading-relaxed mt-0.5">{formatFullStamp(scan.createdAt)}</p>
        </li>
      </ol>
      <p className="px-4 pb-3 font-mono text-[9.5px] uppercase tracking-[0.08em] text-ink-600 leading-relaxed">
        order as the scanner runs it · per-step timings are not recorded
      </p>
    </section>
  )
}

export default function ScanDetail() {
  const { id } = useParams()
  const [user] = useState(() => getSessionUser())
  const [scan, setScan] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  const signedIn = hasSession()

  useEffect(() => {
    if (!signedIn) return undefined
    let cancelled = false
    setLoading(true)
    fetchScan(id)
      .then((data) => {
        if (!cancelled) {
          setScan(data)
          setError(null)
        }
      })
      .catch((e) => {
        if (!cancelled) setError(e.status === 404 ? 'not-found' : e.message)
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [id, signedIn])

  const engines = useMemo(() => (scan ? buildEngineRows(scan) : []), [scan])
  const steps = useMemo(() => (scan ? buildTimeline(scan) : []), [scan])

  if (!signedIn) return <Navigate to="/login" replace />

  if (loading) {
    return (
      <AppShell user={user} crumb="console / scan history / report">
        <p className="font-mono text-[11px] uppercase tracking-[0.1em] text-ink-500 py-10 text-center">loading report…</p>
      </AppShell>
    )
  }

  if (error || !scan) {
    return (
      <AppShell user={user} crumb="console / scan history / report">
        <div className="panel px-4 py-12 text-center">
          <p className="text-[13px] text-ink-100">{error === 'not-found' ? 'No such report' : 'Could not load this report'}</p>
          <p className="text-[11.5px] text-ink-400 mt-1 max-w-[420px] mx-auto">
            {error === 'not-found'
              ? 'It may have been deleted, or it belongs to another account. Reports are only visible to the account that ran them.'
              : error}
          </p>
          <Link to="/scans" className="btn-ghost px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em] mt-4 inline-flex">
            ← BACK TO HISTORY
          </Link>
        </div>
      </AppShell>
    )
  }

  const verdict = String(scan.verdict || 'unknown')
  const headline = (HEADLINE[verdict] || HEADLINE.unknown)[scan.type] || HEADLINE.unknown[scan.type]
  // The subline speaks in the server's engine numbers (VirusTotal's own count),
  // so it cannot disagree with the "engines hit" figure above it.
  const subline = (() => {
    if (scan.type === 'password') {
      const count = Number(scan.result?.breachCount || 0)
      return count > 0
        ? `Appears ${count.toLocaleString()} times across known breaches.`
        : 'Not present in the Pwned Passwords corpus.'
    }
    if (scan.type === 'email') {
      const count = Number(scan.details?.breachCount || 0)
      return count > 0 ? `Listed in ${count} breach${count === 1 ? '' : 'es'}.` : 'No breach lists this address.'
    }
    const hit = scan.enginesHit
    const total = scan.enginesTotal
    if (typeof total !== 'number' || total <= 0) return 'No engine answered for this report.'
    if (hit > 0) return `${hit} of ${total} engines flagged this.`
    return `None of the ${total} engines flagged this.`
  })()
  const raw = JSON.stringify({ id: scan.id, type: scan.type, target: scan.target, verdict: scan.verdict, createdAt: scan.createdAt, durationMs: scan.durationMs, hash: scan.hash, result: scan.result, details: scan.details }, null, 2)

  return (
    <AppShell user={user} crumb={`console / scan history / ${typeLabel(scan).toLowerCase()} report`}>
      <div className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <Link to="/scans" className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-ink-400 hover:text-ink-100">
            ← scan history
          </Link>
          <Link to="/scan" className="btn-ghost px-3 py-[6px] font-mono text-[10.5px] tracking-[0.1em]">
            NEW SCAN →
          </Link>
        </div>

        <section className="panel p-4" aria-label="Verdict">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <span className={verdictPillClass(verdict)}>{verdictLabel(verdict)}</span>
                <span className="font-mono text-[10px] uppercase tracking-[0.1em] text-ink-500">{typeLabel(scan)}</span>
              </div>
              <h1 className="text-[21px] leading-tight font-semibold text-white mt-2">{headline}</h1>
              <p className="font-mono text-[12px] text-ink-200 mt-1 break-all">{scan.target}</p>
              <p className="text-[11.5px] text-ink-400 mt-1">{subline}</p>
            </div>

            <div className="min-w-[240px] max-w-[320px] w-full">
              <Fact label="when" value={formatFullStamp(scan.createdAt)} />
              <Fact label="duration" value={formatDuration(scan.durationMs)} />
              <Fact label="engines hit" value={enginesLabel(scan.enginesHit, scan.enginesTotal)} />
              {scan.hash && <Fact label="sha-256" value={`${scan.hash.slice(0, 16)}…`} title={scan.hash} />}
              <Fact label="report" value={scan.id} />
            </div>
          </div>
        </section>

        <div className="grid grid-cols-1 xl:grid-cols-[minmax(0,1fr)_340px] gap-4 items-start">
          <EnginesPanel scan={scan} rows={engines} />
          <div className="space-y-4">
            <TimelinePanel steps={steps} scan={scan} />
          </div>
        </div>

        <details className="panel group">
          <summary className="panel-head cursor-pointer list-none select-none">
            <h2 className="panel-title">Raw report JSON</h2>
            <span className="panel-meta flex items-center gap-1.5">
              {Math.max(1, Math.round(raw.length / 1024))} KB
              <span className="text-accent-500 group-open:hidden">▸ open</span>
              <span className="hidden group-open:inline text-accent-500">▾ close</span>
            </span>
          </summary>
          <pre className="max-h-[420px] overflow-auto px-4 py-3 font-mono text-[11px] leading-relaxed text-ink-300 whitespace-pre">
{raw}
          </pre>
        </details>
      </div>
    </AppShell>
  )
}
