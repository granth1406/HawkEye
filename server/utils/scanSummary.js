// server/utils/scanSummary.js
//
// One stored ScanReport, reduced to the fields a table row shows. Kept in one
// place because two endpoints serve the same rows - /api/auth/stats for the
// overview and /api/scans for the history page - and a row that means
// something different depending on which page asked for it is a bug waiting.

const TYPE_LABELS = {
  file: 'File',
  url: 'URL',
  password: 'Password',
  email: 'Email',
};

/**
 * How many engines answered, and how many of them flagged the target.
 *
 * Only counts that the report actually contains are returned: a scan with no
 * engine data says `null` so the table can print a dash, instead of a zero
 * that reads like "0 of 0 engines, all clear".
 */
function engineCounts(scan) {
  try {
    if (scan.type === 'file') {
      const attrs = scan.result?.data?.attributes;
      const stats = attrs?.last_analysis_stats || attrs?.stats;
      if (!stats) return null;
      const hit = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
      const total =
        Number(stats.malicious || 0) +
        Number(stats.suspicious || 0) +
        Number(stats.harmless || 0) +
        Number(stats.undetected || 0);
      return total > 0 ? { hit, total } : null;
    }
    if (scan.type === 'url') {
      const stats = scan.result?.virusTotal?.data?.attributes?.stats;
      if (!stats) return null;
      const hit = Number(stats.malicious || 0) + Number(stats.suspicious || 0);
      const total =
        Number(stats.malicious || 0) +
        Number(stats.suspicious || 0) +
        Number(stats.harmless || 0) +
        Number(stats.undetected || 0);
      return total > 0 ? { hit, total } : null;
    }
    if (scan.type === 'password') {
      // One source answers a password check, so it is 1 of 1 or 0 of 1.
      return { hit: Number(scan.result?.breachCount || 0) > 0 ? 1 : 0, total: 1 };
    }
    if (scan.type === 'email') {
      return { hit: Number(scan.details?.breachCount || 0) > 0 ? 1 : 0, total: 1 };
    }
  } catch (err) {
    console.error('Could not read engine counts for scan', scan._id, err.message);
  }
  return null;
}

/**
 * How many detections a stored scan reported.
 *
 * File scans keep the raw VirusTotal report (engine stats), URL scans keep the
 * malicious/suspicious counts in `details`, email checks keep the number of
 * breaches, and a breached password counts as one hit. Anything without real
 * numbers is zero rather than an invented figure.
 */
function countThreats(scan) {
  try {
    if (scan.type === 'file') {
      const attrs = scan.result?.data?.attributes;
      const stats = attrs?.last_analysis_stats || attrs?.stats;
      if (stats) {
        return Number(stats.malicious || 0) + Number(stats.suspicious || 0);
      }
      return 0;
    }
    if (scan.type === 'url') {
      const details = scan.details || {};
      return Number(details.maliciousCount || 0) + Number(details.suspiciousCount || 0);
    }
    if (scan.type === 'email') {
      return Number(scan.details?.breachCount || 0);
    }
    if (scan.type === 'password') {
      return Number(scan.result?.breachCount || 0) > 0 ? 1 : 0;
    }
  } catch (err) {
    console.error('Could not read threat count for scan', scan._id, err.message);
  }
  return 0;
}

/** A row for the table: everything six columns need, and nothing else. */
function summarise(scan) {
  const engines = engineCounts(scan);
  return {
    id: String(scan._id),
    type: scan.type,
    typeLabel: TYPE_LABELS[scan.type] || 'Scan',
    target: scan.target,
    verdict: scan.verdict,
    threats: countThreats(scan),
    enginesHit: engines ? engines.hit : null,
    enginesTotal: engines ? engines.total : null,
    // null, not 0: reports written before timing was recorded have no duration,
    // and "0.0s" would be a number nobody measured.
    durationMs: typeof scan.durationMs === 'number' ? scan.durationMs : null,
    createdAt: scan.createdAt,
  };
}

module.exports = { summarise, countThreats, engineCounts, TYPE_LABELS };
