import React from 'react'

/* The four numbers that answer "what has this account been doing today".
   Each tile carries a number, the thing it counts, and one line of context so
   the figure is not left to be guessed at. */

const Tile = ({ label, value, meta, tone = 'text-ink-100', icon, bar = null }) => (
  <article className="stat-tile" aria-label={`${label}: ${value}. ${meta}`}>
    <div className="flex items-center justify-between gap-2">
      <p className="label-mono">{label}</p>
      {icon && (
        <svg className={`w-3.5 h-3.5 ${tone}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
          <path d={icon} strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      )}
    </div>
    <p className={`num text-[26px] leading-none font-semibold ${tone}`}>{value}</p>
    <p className="font-mono text-[10px] uppercase tracking-[0.06em] text-ink-500 leading-relaxed">{meta}</p>
    {bar && (
      <div className="mt-1 h-[3px] w-full rounded-full bg-ink-800 overflow-hidden" aria-hidden="true">
        <span className={`block h-full ${bar.className}`} style={{ width: `${bar.pct}%` }} />
      </div>
    )}
  </article>
)

export default function StatTiles({ stats, loading = false }) {
  const quota = stats.quota || {}
  const limit = Number(quota.scansLimit || 0)
  const remaining = Number(quota.scansRemaining ?? limit)
  const used = Math.max(0, limit - remaining)
  const pct = limit > 0 ? Math.min(100, (remaining / limit) * 100) : 0
  const low = limit > 0 && remaining <= Math.max(1, Math.round(limit * 0.1))
  const value = (n) => (loading ? '—' : Number(n || 0).toLocaleString())

  return (
    <section aria-label="Today at a glance" className="grid grid-cols-2 xl:grid-cols-4 gap-3">
      <Tile
        label="Scans today"
        value={value(stats.scansToday)}
        meta={limit ? `allowance ${limit} / day` : 'since midnight UTC'}
        icon="M12 7v5l3 2M12 3a9 9 0 100 18 9 9 0 000-18z"
      />
      <Tile
        label="Threats found"
        value={value(stats.threatsDetected)}
        meta="malicious or suspicious verdicts"
        tone="text-red-300"
        icon="M12 9v4m0 4v.5M12 3l9 17H3L12 3z"
      />
      <Tile
        label="Clean"
        value={value(stats.cleanScans)}
        meta="nothing flagged by any engine"
        tone="text-accent-400"
        icon="M9 12l2 2 4-4M12 3a9 9 0 100 18 9 9 0 000-18z"
      />
      <Tile
        label="Quota left"
        value={loading ? '—' : remaining.toLocaleString()}
        meta={
          limit
            ? `${used} used of ${limit} · resets 00:00 UTC`
            : 'no daily allowance configured'
        }
        tone={low ? 'text-yellow-300' : 'text-ink-100'}
        icon="M4 19V5m0 14h16M8 15V9m4 6V6m4 9v-4"
        bar={{ pct, className: low ? 'bg-yellow-400' : 'bg-accent-500' }}
      />
    </section>
  )
}
