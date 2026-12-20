import React, { useMemo } from 'react'
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from 'recharts'

/* Seven days of activity, one stacked bar per day, split by what was scanned.
   A quiet week is shown as a quiet week: the axes stay, and the panel says
   what would fill them, rather than hiding the chart and leaving a gap. */

const SERIES = [
  { key: 'files', label: 'Files', color: '#3ddc84' },
  { key: 'urls', label: 'URLs', color: '#8b95a3' },
  { key: 'passwords', label: 'Passwords', color: '#5d6875' },
]

const TooltipBody = ({ active, payload, label }) => {
  if (!active || !payload || !payload.length) return null
  const total = payload.reduce((sum, p) => sum + Number(p.value || 0), 0)
  return (
    <div className="bg-ink-900 border border-line-strong rounded-md px-2.5 py-2 font-mono text-[11px]">
      <p className="text-ink-300 uppercase tracking-[0.08em] text-[10px] mb-1">
        {label} · {total} scan{total === 1 ? '' : 's'}
      </p>
      {SERIES.map((s) => {
        const hit = payload.find((p) => p.dataKey === s.key)
        return (
          <p key={s.key} className="flex items-center gap-2 text-ink-200">
            <span className="dot" style={{ background: s.color }} />
            <span className="text-ink-400 w-[62px]">{s.label.toLowerCase()}</span>
            <span className="num">{Number(hit?.value || 0)}</span>
          </p>
        )
      })}
    </div>
  )
}

export default function ActivityChart({ chartData = [] }) {
  const { data, total } = useMemo(() => {
    // Each bucket is a calendar day in the reader's timezone; the label is the
    // weekday of that day, read at noon UTC so the label cannot slip a day.
    const label = (date) => {
      if (!date) return ''
      const d = new Date(`${date}T12:00:00.000Z`)
      return new Intl.DateTimeFormat('en-GB', { weekday: 'short' }).format(d)
    }
    const rows = (chartData || []).map((d) => ({
      day: d.day || label(d.date),
      date: d.date,
      files: Number(d.files || 0),
      urls: Number(d.urls || 0),
      passwords: Number(d.passwords || 0),
      emails: Number(d.emails || 0),
    }))
    const sum = rows.reduce((n, r) => n + r.files + r.urls + r.passwords + r.emails, 0)
    return { data: rows, total: sum }
  }, [chartData])

  return (
    <section className="panel flex flex-col" aria-label="Seven day scan activity">
      <div className="panel-head">
        <h2 className="panel-title">Activity · last 7 days</h2>
        <span className="panel-meta">
          {total} scan{total === 1 ? '' : 's'}
        </span>
      </div>

      <div className="flex items-center gap-4 px-4 pt-3">
        {SERIES.map((s) => (
          <span key={s.key} className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-[0.08em] text-ink-400">
            <span className="dot" style={{ background: s.color }} />
            {s.label}
          </span>
        ))}
      </div>

      <div className="relative px-2 pb-2 pt-1" style={{ minHeight: 232 }}>
        <ResponsiveContainer width="100%" height={232}>
          <BarChart data={data} margin={{ top: 8, right: 12, left: -22, bottom: 0 }} barCategoryGap="28%">
            <CartesianGrid strokeDasharray="2 4" stroke="#1b2129" vertical={false} />
            <XAxis
              dataKey="day"
              stroke="#5d6875"
              tick={{ fontSize: 10, fontFamily: 'monospace' }}
              tickLine={false}
              axisLine={{ stroke: '#1b2129' }}
            />
            <YAxis
              stroke="#5d6875"
              tick={{ fontSize: 10, fontFamily: 'monospace' }}
              tickLine={false}
              axisLine={false}
              allowDecimals={false}
              width={44}
            />
            <Tooltip cursor={{ fill: 'rgba(255,255,255,0.03)' }} content={<TooltipBody />} />
            {SERIES.map((s) => (
              <Bar
                key={s.key}
                dataKey={s.key}
                stackId="a"
                fill={s.color}
                radius={[2, 2, 0, 0]}
                maxBarSize={34}
                isAnimationActive={false}
              />
            ))}
          </BarChart>
        </ResponsiveContainer>

        {total === 0 && (
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
            <p className="text-[12px] text-ink-400 text-center max-w-[260px] bg-ink-900/80 px-3 py-2 rounded-md">
              No scans in the last seven days. Run one and the bars fill in, one per day.
            </p>
          </div>
        )}
      </div>
    </section>
  )
}
