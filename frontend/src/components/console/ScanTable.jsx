import React from 'react'
import { Link } from 'react-router-dom'
import { enginesLabel, formatDuration, formatStamp, relativeTime, typeLabel, verdictLabel, verdictPillClass } from '../../lib/scans'

/* The scan table: six columns, one row per scan, every cell a fact the report
   actually holds. A number the server did not send prints as a dash.

   Sorting is owned by the page, not the table: the overview sorts the ten rows
   it has, and the history page asks the server to sort the whole set. */

const COLUMNS = [
  { key: 'target', label: 'Target', className: 'w-[38%]' },
  { key: 'type', label: 'Type', className: 'w-[84px]' },
  { key: 'verdict', label: 'Verdict', className: 'w-[122px]' },
  { key: 'engines', label: 'Engines hit', className: 'w-[104px]', sortable: false },
  { key: 'durationMs', label: 'Duration', className: 'w-[92px]' },
  { key: 'createdAt', label: 'When', className: 'w-[112px]' },
]

const TypeIcon = ({ type }) => {
  const paths = {
    file: 'M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5zM14 3v5h5',
    url: 'M10 13a5 5 0 007 0l2-2a5 5 0 00-7-7l-1 1M14 11a5 5 0 00-7 0l-2 2a5 5 0 007 7l1-1',
    password: 'M15 7a4 4 0 11-3.4 6.1L9 15.7V18H6v-3l5.9-5.9A4 4 0 0115 7z',
    email: 'M3 6h18v12H3zM3 7l9 6 9-6',
  }
  return (
    <svg className="w-3.5 h-3.5 text-ink-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
      <path d={paths[type] || paths.url} strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

const SortMark = ({ active, dir }) => (
  <span className={`ml-1 font-mono text-[9px] ${active ? 'text-accent-400' : 'text-ink-600'}`} aria-hidden="true">
    {active ? (dir === 'asc' ? '▲' : '▼') : '↕'}
  </span>
)

const EnginesCell = ({ row }) => {
  const label = enginesLabel(row.enginesHit, row.enginesTotal)
  const flagged = row.enginesHit > 0
  if (label === '—') return <span className="font-mono text-[11.5px] text-ink-500">—</span>
  return (
    <span className={`font-mono text-[11.5px] num ${flagged ? 'text-red-300' : 'text-ink-300'}`}>
      {label}
      <span className="ml-1 text-[10px] text-ink-500">engines</span>
    </span>
  )
}

export default function ScanTable({
  rows = [],
  sort = { key: 'createdAt', dir: 'desc' },
  onSort = null,
  sortableKeys = ['target', 'type', 'verdict', 'durationMs', 'createdAt'],
  empty = null,
  loading = false,
}) {
  if (loading && rows.length === 0) {
    return (
      <div className="py-10 text-center">
        <p className="font-mono text-[11px] uppercase tracking-[0.1em] text-ink-500">loading history…</p>
      </div>
    )
  }

  if (rows.length === 0) return <div>{empty}</div>

  const th = (col) => {
    const sortable = onSort && sortableKeys.includes(col.key) && col.sortable !== false
    const active = sort.key === col.key
    return (
      <th
        key={col.key}
        className={col.className}
        aria-sort={active ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none'}
        scope="col"
      >
        {sortable ? (
          <button
            type="button"
            onClick={() => onSort(col.key)}
            className={`inline-flex items-center uppercase tracking-[0.12em] transition-colors hover:text-ink-200 focus:outline-none focus-visible:text-accent-400 ${
              active ? 'text-ink-200' : ''
            }`}
            title={`Sort by ${col.label.toLowerCase()}`}
          >
            {col.label}
            <SortMark active={active} dir={sort.dir} />
          </button>
        ) : (
          <span>{col.label}</span>
        )}
      </th>
    )
  }

  return (
    <>
      {/* Table: the full six columns from md up. */}
      <div className="hidden md:block overflow-x-auto">
        <table className="table-console" role="table">
          <caption className="sr-only">
            Scan history: target, type, verdict, engines that flagged it, how long the scan took, and when it ran. Each row opens
            the full report.
          </caption>
          <thead>
            <tr>{COLUMNS.map(th)}</tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.id} className="cursor-pointer">
                <td className="max-w-0">
                  <Link
                    to={`/scans/${row.id}`}
                    className="flex items-center gap-2 min-w-0 group focus:outline-none"
                    aria-label={`Open the report for ${row.target}`}
                  >
                    <TypeIcon type={row.type} />
                    <span className="font-mono text-[12px] text-ink-100 truncate group-hover:text-accent-400 transition-colors">
                      {row.target}
                    </span>
                  </Link>
                </td>
                <td>
                  <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-ink-400">{typeLabel(row)}</span>
                </td>
                <td>
                  <span className={verdictPillClass(row.verdict)}>{verdictLabel(row.verdict)}</span>
                </td>
                <td>
                  <EnginesCell row={row} />
                </td>
                <td>
                  <span className={`font-mono text-[11.5px] num ${row.durationMs == null ? 'text-ink-500' : 'text-ink-200'}`}>
                    {formatDuration(row.durationMs)}
                  </span>
                </td>
                <td>
                  <span className="font-mono text-[11px] text-ink-400" title={row.createdAt ? new Date(row.createdAt).toString() : ''}>
                    {row.time || formatStamp(row.createdAt)}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Cards: the same six facts, stacked, on a phone. */}
      <ul className="md:hidden divide-y divide-line-soft">
        {rows.map((row) => (
          <li key={row.id}>
            <Link to={`/scans/${row.id}`} className="block px-3 py-2.5 hover:bg-ink-850 focus:outline-none">
              <div className="flex items-center gap-2">
                <span className={verdictPillClass(row.verdict)}>{verdictLabel(row.verdict)}</span>
                <span className="ml-auto font-mono text-[10px] text-ink-500">{row.time || relativeTime(row.createdAt)}</span>
              </div>
              <p className="mt-1.5 font-mono text-[11.5px] text-ink-100 truncate">{row.target}</p>
              <p className="mt-1 font-mono text-[10px] uppercase tracking-[0.06em] text-ink-500 flex items-center gap-2 flex-wrap">
                <span className="flex items-center gap-1.5">
                  <TypeIcon type={row.type} />
                  {typeLabel(row)}
                </span>
                <span className="text-ink-600">·</span>
                <span>
                  {enginesLabel(row.enginesHit, row.enginesTotal) === '—'
                    ? 'no engine data'
                    : `${enginesLabel(row.enginesHit, row.enginesTotal)} engines`}
                </span>
                <span className="text-ink-600">·</span>
                <span>{formatDuration(row.durationMs)}</span>
              </p>
            </Link>
          </li>
        ))}
      </ul>
    </>
  )
}
