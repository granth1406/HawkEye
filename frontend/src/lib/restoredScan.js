// frontend/src/lib/restoredScan.js
//
// A stored report, turned back into the shape the verdict panel renders for a
// live scan.
//
// The console used to open on an empty panel. Now it opens on the account's
// most recent report, loaded from the server, and stays there until a new scan
// replaces it. The panel is the same component in both cases, so a stored
// report has to be put back into the shape a live response has.
//
// The two shapes differ because the server stores what the engines said, not
// the summary it sent the browser: a URL report keeps the raw VirusTotal
// analysis in `result` and the derived counts in `details`, while the live
// response has them flattened. Everything below is read out of the report
// itself - nothing is invented, and anything the report does not carry (the
// redirect chain, the warnings list) is left out rather than guessed at.

const statsOf = (vt) => vt?.data?.attributes?.stats || vt?.data?.attributes?.last_analysis_stats || null

/** URL: safeBrowsing/virusTotal become the words the panel tests for. */
function urlResult(report) {
  const details = report.details || {}
  const stats = statsOf(report.result?.virusTotal)
  const matches = report.result?.safeBrowsing?.matches || []
  const sbConfigured = details.safeBrowsingConfigured !== false
  const vtConfigured = details.virusTotalConfigured !== false

  return {
    verdict: report.verdict,
    safeBrowsing: !sbConfigured ? 'not-configured' : matches.length > 0 ? 'threat-found' : 'clean',
    // The panel only reads this for its own label when there are no stats, so
    // "unavailable" here means "configured, but no analysis came back".
    virusTotal: !vtConfigured ? 'not-configured' : stats ? 'reported' : 'unavailable',
    stats,
    heuristics: details.heuristics || null,
    domain: details.domain || null,
    disagreement: details.disagreement || null,
    // The redirect chain and the warning list are built while the scan runs and
    // are not part of the stored report, so a restored scan shows neither.
    redirects: null,
    warnings: [],
  }
}

/** File: the panel reads VirusTotal out of result.result, the rest from result. */
function fileResult(report) {
  const details = report.details || {}
  return {
    verdict: report.verdict,
    hash: report.hash || null,
    result: report.result || null,
    heuristics: details.heuristics || null,
    engines: details.engines || null,
    archive: details.archive || details.engines?.archive || null,
    virusTotal: details.virusTotal || null,
    disagreement: details.disagreement || null,
    warnings: [],
  }
}

/**
 * Password: the report keeps the count and the strength, never the password.
 *
 * A report with a `total` is a multi-password check, whose numbers mean
 * something else (how many passwords were found, not how often one appears).
 * The panel has no rendering for that, so it is not restored.
 */
function passwordResult(report) {
  const stored = report.result || {}
  if (typeof stored.total === 'number') return null
  const breachCount = Number(stored.breachCount || 0)
  return {
    breached: breachCount > 0,
    breachCount,
    severity: stored.severity || null,
    passwordStrength: stored.passwordStrength || null,
  }
}

const RESULT_FOR = {
  url: urlResult,
  file: fileResult,
  password: passwordResult,
}

/**
 * The panel's `scan` prop, built from a stored report.
 *
 * `at` is when the scan ran, so the panel's own timestamp and the restored line
 * agree. `restored` marks it: the panel uses it to say which scan is on screen
 * and that it is not a live result.
 */
export function toPanelScan(report) {
  if (!report || !report.id || !RESULT_FOR[report.type]) return null
  const result = RESULT_FOR[report.type](report)
  // A report the panel cannot render honestly leaves the panel idle rather
  // than showing a verdict built from numbers that mean something else.
  if (!result) return null
  return {
    id: report.id,
    type: report.type,
    target: report.target,
    result,
    at: report.createdAt,
    createdAt: report.createdAt,
    durationMs: typeof report.durationMs === 'number' ? report.durationMs : null,
    restored: true,
  }
}
