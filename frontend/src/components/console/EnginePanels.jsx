import React from 'react'

/* The engines that sit next to VirusTotal and the heuristics: YARA, ClamAV,
   the domain registry, and what a document actually does.
   Each renders its own "not configured" state rather than hiding, so a quiet
   verdict never looks like a clean one. */

const SeverityTone = (severity) => {
  const s = String(severity || '').toLowerCase()
  if (s === 'high') return 'text-red-300 border-red-500/40 bg-red-500/10'
  if (s === 'medium') return 'text-yellow-200 border-yellow-400/40 bg-yellow-400/10'
  return 'text-ink-200 border-ink-600 bg-ink-800/60'
}

const Row = ({ label, value, tone = 'text-ink-100' }) => (
  <div className="flex items-baseline justify-between gap-3">
    <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500">{label}</span>
    <span className={`font-mono text-[11px] ${tone} text-right`}>{value}</span>
  </div>
)

export function YaraPanel({ engines }) {
  const yara = engines?.yara
  if (!yara) return null
  const matches = yara.matches || []
  const loaded = yara.rulesLoaded ?? 0

  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">YARA · pattern rules</p>
        <p className="font-mono text-[10px] text-ink-500">
          {loaded} rule{loaded === 1 ? '' : 's'} loaded
        </p>
      </div>

      {matches.length > 0 ? (
        <ul className="mt-2 space-y-2">
          {matches.map((m) => (
            <li key={`${m.rule}-${m.offset}`} className="border-l-2 border-ink-700 pl-2.5">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[11.5px] text-ink-100">{m.rule}</span>
                <span className={`font-mono text-[9.5px] uppercase tracking-[0.08em] border rounded px-1.5 py-[1px] ${SeverityTone(m.severity)}`}>
                  {m.severity || 'medium'}
                </span>
                {typeof m.offset === 'number' && (
                  <span className="font-mono text-[10px] text-ink-500">offset {m.offset}</span>
                )}
              </div>
              <p className="text-[11px] text-ink-400 leading-snug mt-0.5">
                {m.description || 'matched the uploaded bytes'}
                {m.author ? <span className="text-ink-500"> · {m.author}</span> : null}
                {m.tags && m.tags.length ? <span className="text-ink-500"> · {m.tags.join(', ')}</span> : null}
              </p>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[11.5px] text-ink-400">
          {yara.error
            ? `The rules could not be read: ${yara.error}`
            : loaded
            ? 'No rule matched these bytes. That is not a clean bill of health - it means nothing in this ruleset recognised it.'
            : 'No rules loaded. Point YARA_RULES_DIR at a rules directory to use this engine.'}
        </p>
      )}

      {yara.errors && yara.errors.length > 0 && (
        <p className="mt-2 font-mono text-[10px] text-yellow-200/80">{yara.errors.length} rule file(s) could not be parsed.</p>
      )}
    </div>
  )
}

export function ClamavPanel({ engines }) {
  const clam = engines?.clamav
  if (!clam) return null
  const state = !clam.configured
    ? { text: 'Not configured', tone: 'text-ink-300', note: 'set CLAMAV_HOST or CLAMAV_SOCKET on the server' }
    : clam.infected
    ? { text: 'Signature match', tone: 'text-red-300', note: clam.signature || 'unnamed signature' }
    : clam.ok
    ? { text: 'No signature matched', tone: 'text-accent-400', note: 'clamd answered clean' }
    : {
        text: clam.reason === 'unreachable' ? 'Engine unreachable' : 'Engine error',
        tone: 'text-yellow-200',
        note: 'the scan carried on without it',
      }

  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">ClamAV · signatures</p>
        <p className={`font-mono text-[10.5px] ${state.tone}`}>{state.text}</p>
      </div>
      <p className="mt-1 font-mono text-[11px] text-ink-300 break-all">{state.note}</p>
    </div>
  )
}

export function DocumentPanel({ result }) {
  const doc = result.document || result.engines?.document
  if (!doc || !doc.facts) return null
  const facts = doc.facts
  const isPdf = doc.kind === 'pdf'
  const isOffice = doc.kind === 'ooxml' || doc.kind === 'ole2'
  if (!isPdf && !isOffice) return null

  const lines = isPdf
    ? [
        ['JavaScript', facts.pdf_javascript],
        ['Acts on open', facts.pdf_autoaction],
        ['Launch action', facts.pdf_launch],
        ['Embedded files', facts.pdf_embedded],
        ['Object streams', facts.pdf_objstm],
        ['XFA form', facts.pdf_xfa],
      ]
    : [
        ['Container', doc.kind === 'ooxml' ? 'OOXML (zip package)' : 'OLE2 (legacy binary)'],
        ['VBA project', facts.hasVba],
        ['Auto-exec entry points', (facts.autoExec || []).join(', ') || 'none found'],
      ]

  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">Document detail · {isPdf ? 'PDF' : 'Office'}</p>
        <p className="font-mono text-[10px] text-ink-500">{isPdf ? 'structure' : `${facts.entries || 0} parts`}</p>
      </div>

      <ul className="mt-2 space-y-1">
        {lines.map(([label, value]) => (
          <li key={label} className="flex items-baseline justify-between gap-3">
            <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-ink-500">{label}</span>
            <span
              className={`font-mono text-[11px] text-right ${
                value === true ? 'text-yellow-200' : value === false ? 'text-ink-400' : 'text-ink-100'
              }`}
            >
              {typeof value === 'boolean' ? (value ? 'yes' : 'no') : value}
            </span>
          </li>
        ))}
      </ul>

      {facts.vbaExcerpt && (
        <>
          <p className="label-mono mt-3 mb-1">Macro source</p>
          <pre className="max-h-40 overflow-auto rounded bg-ink-950/70 border border-ink-800 p-2 font-mono text-[10.5px] leading-relaxed text-ink-200 whitespace-pre-wrap">
            {facts.vbaExcerpt}
          </pre>
        </>
      )}

      {(doc.signals || []).length > 0 && (
        <ul className="mt-2 space-y-1">
          {doc.signals.map((s) => (
            <li key={s.id} className="text-[11px] text-ink-300">
              <span className="text-ink-100">{s.label}</span>
              <span className="font-mono text-[10px] text-ink-500"> +{s.weight}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

export function DomainPanel({ result }) {
  const domain = result.domain
  if (!domain) return null
  const age = domain.ageDays

  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">Domain age · RDAP</p>
        <p
          className={`font-mono text-[10.5px] ${
            !domain.ok ? 'text-ink-400' : age < 30 ? 'text-red-300' : 'text-accent-400'
          }`}
        >
          {!domain.ok ? 'unavailable' : age < 30 ? 'newly registered' : 'established'}
        </p>
      </div>

      {domain.ok ? (
        <div className="mt-2 space-y-1">
          <Row label="domain" value={domain.domain} />
          <Row
            label="registered"
            value={age === 0 ? 'today' : `${age} day${age === 1 ? '' : 's'} ago`}
            tone={age < 30 ? 'text-red-300' : 'text-ink-100'}
          />
          {domain.registrar && <Row label="registrar" value={domain.registrar} />}
        </div>
      ) : (
        <p className="mt-2 text-[11.5px] text-ink-400">
          The registry could not be reached ({domain.reason || 'unreachable'}), so this verdict is missing domain age.
        </p>
      )}
    </div>
  )
}

export function ChainPanel({ redirects }) {
  if (!redirects) return null
  const hops = redirects.hops || []
  const changed = redirects.final && redirects.final !== redirects.start
  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">Redirect chain</p>
        <p className={`font-mono text-[10.5px] ${redirects.blocked ? 'text-red-300' : changed ? 'text-yellow-200' : 'text-ink-400'}`}>
          {redirects.blocked ? 'blocked' : `${redirects.hopCount} hop${redirects.hopCount === 1 ? '' : 's'}`}
        </p>
      </div>

      <ol className="mt-2 space-y-1">
        {hops.map((h, i) => (
          <li key={`${h.url}-${i}`} className="flex items-start gap-2">
            <span className="font-mono text-[10px] text-ink-500 w-4 shrink-0 pt-[2px]">{i + 1}</span>
            <div className="min-w-0 flex-1">
              <p className={`font-mono text-[11px] break-all ${h.blocked ? 'text-red-300' : 'text-ink-200'}`}>{h.url}</p>
              <p className="font-mono text-[10px] text-ink-500">
                {h.blocked ? `blocked: ${h.reason}` : h.error ? h.error : h.status ? `${h.status}${h.contentType ? ` · ${h.contentType}` : ''}` : 'no response'}
              </p>
            </div>
          </li>
        ))}
      </ol>

      {redirects.blocked && (
        <p className="mt-2 text-[11px] text-red-200/90 border-l-2 border-red-500/50 pl-2">
          The scanner stopped at hop {redirects.blocked.hop + 1}: a link that points into a private or metadata address is not followed.
        </p>
      )}
      {redirects.truncated && (
        <p className="mt-2 text-[11px] text-yellow-200/90">The chain is longer than the 10-hop limit and was cut off.</p>
      )}
    </div>
  )
}

export function ArchivePanel({ archive }) {
  if (!archive) return null
  const files = archive.files || []
  const refused = archive.refused || []
  return (
    <div className="mt-3 panel-sunken p-3">
      <div className="flex items-center justify-between gap-3">
        <p className="label-mono">Archive contents</p>
        <p className="font-mono text-[10.5px] text-ink-400">
          {archive.entries || 0} entries · {archive.totals?.analysed || 0} scanned
        </p>
      </div>

      {files.length ? (
        <ul className="mt-2 divide-y divide-ink-800">
          {files.map((f) => (
            <li key={f.name} className="py-1.5 flex items-start justify-between gap-3">
              <div className="min-w-0">
                <p className="font-mono text-[11px] text-ink-100 break-all">{f.name}</p>
                <p className="text-[10.5px] text-ink-500">
                  {Math.max(1, Math.round((f.size || 0) / 1024))} KB
                  {f.yara && f.yara.length ? ` · ${f.yara.join(', ')}` : ''}
                  {f.skipped ? ` · ${f.skipped}` : ''}
                </p>
                {(f.children || []).length > 0 && (
                  <p className="text-[10.5px] text-ink-500">nested: {f.children.map((c) => c.name).join(', ')}</p>
                )}
              </div>
              <span
                className={`font-mono text-[9.5px] uppercase tracking-[0.08em] border rounded px-1.5 py-[1px] shrink-0 ${
                  f.verdict === 'malicious'
                    ? 'text-red-300 border-red-500/40 bg-red-500/10'
                    : f.verdict === 'suspicious'
                    ? 'text-yellow-200 border-yellow-400/40 bg-yellow-400/10'
                    : 'text-ink-400 border-ink-700'
                }`}
              >
                {f.verdict || 'not checked'}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="mt-2 text-[11.5px] text-ink-400">Nothing inside could be read.</p>
      )}

      {refused.length > 0 && (
        <>
          <p className="label-mono mt-3 mb-1">Refused</p>
          <ul className="space-y-1">
            {refused.map((r) => (
              <li key={`${r.name}-${r.reason}`} className="text-[11px] text-ink-400">
                <span className="font-mono text-ink-300 break-all">{r.name}</span> · {r.reason}
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  )
}
