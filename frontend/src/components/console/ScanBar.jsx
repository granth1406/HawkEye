import React, { useRef } from 'react'

const SEGMENTS = [
  { id: 'url', label: 'URL' },
  { id: 'file', label: 'FILE' },
  { id: 'password', label: 'PASSWORD' },
  { id: 'feeds', label: 'FEEDS' },
]

const FieldIcon = ({ type }) => {
  const paths = {
    url: 'M10 13a5 5 0 007 0l2-2a5 5 0 00-7-7l-1 1M14 11a5 5 0 00-7 0l-2 2a5 5 0 007 7l1-1',
    file: 'M14 3H7a2 2 0 00-2 2v14a2 2 0 002 2h10a2 2 0 002-2V8l-5-5zM14 3v5h5',
    password: 'M15 7a4 4 0 11-3.4 6.1L9 15.7V18H6v-3l5.9-5.9A4 4 0 0115 7z',
    feeds: 'M4 6h16M4 12h16M4 18h10',
  }
  return (
    <svg className="w-4 h-4 text-ink-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.6} aria-hidden="true">
      <path d={paths[type]} strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

/**
 * The primary action of the console: pick a target type, give it a value,
 * run it. Submits to the same endpoints the dedicated scanner pages use.
 */
export default function ScanBar({
  type,
  onTypeChange,
  value,
  onValueChange,
  file,
  onFileChange,
  onScan,
  scanning = false,
  stage = null,
  error = null,
}) {
  const fileInputRef = useRef(null)

  const placeholder = {
    url: 'https://example.com/login',
    password: 'password to check — never stored',
  }[type]

  // The FEEDS tab does its own lookup inside the panel, so the bar carries no
  // field or submit button for it.
  const isFeeds = type === 'feeds'
  const canSubmit = isFeeds ? false : type === 'file' ? Boolean(file) : Boolean(value && value.trim())

  const handleSubmit = (e) => {
    e.preventDefault()
    if (canSubmit && !scanning) onScan()
  }

  return (
    <form onSubmit={handleSubmit} className="panel p-2 flex flex-col gap-2" aria-label="Run a scan">
      <div className="flex flex-col md:flex-row items-stretch gap-2">
        {/* Segmented control */}
        <div className="flex items-center gap-0.5 bg-ink-950 border border-line-strong rounded-md p-[3px]" role="tablist" aria-label="Scan target type">
          {SEGMENTS.map((seg) => {
            const active = seg.id === type
            return (
              <button
                key={seg.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onTypeChange(seg.id)}
                className={`px-3 py-[6px] rounded font-mono text-[10.5px] font-semibold tracking-[0.1em] transition-colors ${
                  active
                    ? 'bg-accent-500/15 text-accent-400 border border-accent-600/40'
                    : 'text-ink-400 border border-transparent hover:text-ink-200'
                }`}
              >
                {seg.label}
              </button>
            )
          })}
        </div>

        {/* Target input. The FEEDS tab has its own box in the panel. */}
        {isFeeds ? (
          <div className="flex-1 flex items-center gap-2 bg-ink-950 border border-line-strong rounded-md px-3 py-[9px]">
            <FieldIcon type="feeds" />
            <span className="font-mono text-[12.5px] text-ink-400 truncate">
              look up a hash, URL, IP or domain across every configured feed
            </span>
          </div>
        ) : (
        <div className="flex-1 flex items-center gap-2 bg-ink-950 border border-line-strong rounded-md px-3 focus-within:border-accent-600 focus-within:ring-1 focus-within:ring-accent-600/30">
          <FieldIcon type={type} />
          {type === 'file' ? (
            <>
              <input
                ref={fileInputRef}
                type="file"
                className="hidden"
                id="console-file-input"
                onChange={(e) => onFileChange(e.target.files?.[0] || null)}
                aria-label="Choose a file to scan"
              />
              <label
                htmlFor="console-file-input"
                className="flex-1 cursor-pointer py-[9px] font-mono text-[12.5px] truncate text-ink-200"
              >
                {file ? file.name : 'choose file — max 32 MB'}
              </label>
              {file && (
                <span className="font-mono text-[10.5px] text-ink-400 shrink-0">
                  {(file.size / 1024).toFixed(1)} KB
                </span>
              )}
            </>
          ) : (
            <input
              type={type === 'password' ? 'password' : 'text'}
              value={value}
              onChange={(e) => onValueChange(e.target.value)}
              placeholder={placeholder}
              aria-label={`${type} to scan`}
              className="flex-1 bg-transparent py-[9px] font-mono text-[12.5px] text-ink-100 placeholder:text-ink-500 focus:outline-none min-w-0"
            />
          )}
        </div>
        )}

        {!isFeeds && (
          <button
            type="submit"
            disabled={!canSubmit || scanning}
            className="btn-accent px-5 py-[9px] font-mono text-[11px] tracking-[0.12em] shrink-0"
          >
            {!scanning ? 'SCAN →' : type === 'file' ? (stage?.stage === 'analysing' ? 'ANALYSING…' : 'UPLOADING…') : 'SCANNING…'}
          </button>
        )}
      </div>

      {error && (
        <p className="px-1 font-mono text-[11px] text-red-300" role="alert">
          {error}
        </p>
      )}
    </form>
  )
}
