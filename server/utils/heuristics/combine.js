/**
 * How the local score and the engines' answer become one verdict.
 *
 * The rules, in order:
 *   - An engine detection is never overruled by a low heuristic score.
 *   - A heuristic score can raise a clean answer to "suspicious", never to
 *     "malicious" on its own when the engines actually answered clean.
 *   - With no engine answer at all, the heuristics carry the verdict, and a low
 *     score means "not checked", not "clean".
 *
 * YARA and ClamAV are engines on the same footing as VirusTotal: a ClamAV
 * signature or a high-severity YARA rule is a detection and is never talked
 * down by a quiet heuristic score. A medium rule can raise "clean" to
 * "suspicious", the same way the heuristic score can.
 */
function combineVerdicts({ vtVerdict = null, vtAvailable = false, heuristic = null, yara = null, clamav = null }) {
    const h = heuristic || { score: 0, verdict: 'unknown' };
    const vt = String(vtVerdict || 'unknown').toLowerCase();
    const notes = [];

    // A signature or a high-severity rule outranks everything below.
    const yaraHigh = Boolean(yara?.highSeverity?.length);
    const clamHit = Boolean(clamav?.infected);

    if (clamHit) {
        notes.push(`ClamAV matched the ${clamav.signature} signature.`);
        return { verdict: 'malicious', disagreement: vt === 'safe' && vtAvailable ? 'clamav-only' : null, notes };
    }

    if (yaraHigh) {
        notes.push(`A high-severity YARA rule matched: ${yara.highSeverity.join(', ')}.`);
        return { verdict: 'malicious', disagreement: vt === 'safe' && vtAvailable ? 'yara-only' : null, notes };
    }

    if (vt === 'malicious') {
        if (h.score < 20) {
            notes.push('VirusTotal flags this, but the local checks found nothing unusual - the engines know something the bytes alone do not show.');
        }
        return { verdict: 'malicious', disagreement: h.score < 20 ? 'vt-only' : null, notes };
    }

    if (h.verdict === 'malicious') {
        if (vtAvailable && vt === 'safe') {
            notes.push(`VirusTotal found nothing, but the local analysis scored ${h.score}/100. Treat this as unverified until you know why.`);
            return { verdict: 'suspicious', disagreement: 'heuristics-only', notes };
        }
        return { verdict: 'malicious', disagreement: vtAvailable && vt !== 'safe' ? null : 'heuristics-only', notes };
    }

    if (vt === 'suspicious') return { verdict: 'suspicious', disagreement: null, notes };
    if (h.verdict === 'suspicious') {
        if (vtAvailable && vt === 'safe') notes.push(`VirusTotal found nothing, but the local analysis scored ${h.score}/100.`);
        return { verdict: 'suspicious', disagreement: vtAvailable && vt === 'safe' ? 'heuristics-only' : null, notes };
    }

    // A medium or low rule match is worth a look but is not a detection.
    if (yara?.matches?.length) {
        notes.push(`YARA matched ${yara.matches.length} rule(s) without a high-severity hit; worth a look, not a detection on its own.`);
        if (vt !== 'safe') return { verdict: 'suspicious', disagreement: 'yara-only', notes };
    }

    if (vt === 'safe' && vtAvailable) return { verdict: 'safe', disagreement: null, notes };

    // Nothing decisive either way.
    notes.push('No engine answered, so this is the local analysis alone - it cannot prove a file clean.');
    return { verdict: 'unknown', disagreement: null, notes };
}

module.exports = { combineVerdicts };
