import React from 'react'
import { Link } from 'react-router-dom'
import { relativeTime, typeLabel, verdictLabel } from '../../lib/scans'

/* The last few scans, as a list rather than a table: enough to see what you did
   recently and jump back into a report, small enough for a sidebar. */

const dotTone = (verdict) =>
  verdict === 'malicious'
    ? 'bg-red-400'
    : verdict === 'suspicious'
    ? 'bg-yellow-400'
    : verdict === 'safe'
    ? 'bg-accent-500'
    : 'bg-ink-500'

export default function RecentScans({ rows = [], title = 'Recent scans', limit = 6, showViewAll = true, empty = null }) {
  return (
    <section className="panel flex flex-col" aria-label={title}>
      <div className="panel-head">
        <h2 className="panel-title">{title}</h2>
        {showViewAll && (
          <Link to="/scans" className="panel-meta link-quiet hover:underline">
            view all →
          </Link>
        )}
      </div>

      {rows.length === 0 ? (
        empty || (
          <div className="flex-1 flex flex-col items-center justify-center text-center gap-2 px-4 py-8">
            <p className="text-[12.5px] text-ink-200">No scans yet</p>
            <p className="text-[11.5px] text-ink-400 max-w-[220px]">
              Start with a URL. It needs no API key and takes a few seconds.
            </p>
            <Link to="/scan" className="btn-accent px-3 py-1.5 font-mono text-[10.5px] tracking-[0.1em] mt-1">
              RUN A SCAN →
            </Link>
          </div>
        )
      ) : (
        <ul className="divide-y divide-line-soft">
          {rows.slice(0, limit).map((row) => (
            <li key={row.id}>
              <Link
                to={`/scans/${row.id}`}
                className="flex items-center gap-2 px-3 py-[9px] hover:bg-ink-850 transition-colors focus:outline-none focus-visible:bg-ink-850"
              >
                <span className={`dot shrink-0 ${dotTone(row.verdict)}`} />
                <div className="min-w-0 flex-1">
                  <p className="font-mono text-[11.5px] text-ink-100 truncate">{row.name || row.target}</p>
                  <p className="font-mono text-[9.5px] uppercase tracking-[0.08em] text-ink-500 mt-0.5">
                    {typeLabel(row)} · {row.time || relativeTime(row.createdAt)}
                  </p>
                </div>
                <span className="font-mono text-[10px] text-ink-400 shrink-0">{verdictLabel(row.verdict)}</span>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
