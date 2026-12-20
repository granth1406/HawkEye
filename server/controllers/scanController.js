const fs = require('fs');
const computeFileHash = require('../utils/hashFile');
const vt = require('../utils/virusTotal');
const ScanReport = require('../models/ScanReport');
const heuristics = require('../utils/heuristics');
const yara = require('../utils/engines/yara');
const clamav = require('../utils/engines/clamav');
const deepParse = require('../utils/engines/deepParse');
const zipScan = require('../utils/zipScan');
const malwareBazaar = require('../utils/malwareBazaar');

// A finished report younger than this is reused for the same file instead of
// asking VirusTotal again. It makes a repeat scan instant and saves quota.
const CACHE_HOURS = Number(process.env.SCAN_CACHE_HOURS || 24);

/**
 * Parses the VirusTotal file analysis report to determine a simple verdict.
 */
function parseVtFileVerdict(vtData) {
    try {
        const attrs = vtData?.data?.attributes;
        const stats = attrs?.last_analysis_stats || attrs?.stats;
        if (!stats) return 'unknown';
        if (stats.malicious > 0) return 'malicious';
        if (stats.suspicious > 0) return 'suspicious';
        return 'safe';
    } catch (e) {
        console.error('Error parsing VT file verdict:', e);
        return 'unknown';
    }
}

function cleanup(filePath) {
    try {
        if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch (e) {
        console.error('[SCAN] Could not delete temp file:', e.message);
    }
}

/**
 * The local analysis runs first and never throws: if it fails, the scan carries
 * on with the engines and says the local pass failed.
 */
async function runHeuristics(filePath, name) {
    try {
        return await heuristics.analyzeFile(filePath, name);
    } catch (err) {
        console.error('[SCAN] Local heuristics failed:', err.message);
        return {
            engine: 'heuristics',
            error: err.message,
            score: 0,
            verdict: 'unknown',
            summary: 'the local analysis could not run',
            signals: [],
        };
    }
}

/** Why VirusTotal is not part of this answer, in words the user can act on. */
function vtUnavailable(kind) {
    switch (kind) {
        case 'not_configured':
            return {
                virusTotal: 'not-configured',
                warning: 'VirusTotal is not configured on this server, so this is the local analysis alone. Set VT_API_KEY in server/.env for engine detections.',
            };
        case 'rate_limited':
            return {
                virusTotal: 'rate-limited',
                warning: 'VirusTotal is rate limiting this server, so this verdict comes from the local analysis alone. Try again in a minute for the engines.',
            };
        case 'unauthorized':
            return {
                virusTotal: 'unauthorized',
                warning: 'VirusTotal rejected this server\'s API key, so this verdict comes from the local analysis alone. Check VT_API_KEY.',
            };
        default:
            return {
                virusTotal: 'unavailable',
                warning: 'VirusTotal could not be reached, so this verdict comes from the local analysis alone.',
            };
    }
}

/**
 * YARA, ClamAV and document deep parsing.
 *
 * Every one of these is optional and none of them may fail the scan: an engine
 * that is off, missing or slow reports that and the verdict is built from
 * whatever did answer. This is the same contract VirusTotal has.
 */
async function runLocalEngines(filePath, heuristic, hash) {
    const engines = {
        yara: { matches: [], highSeverity: [], rulesLoaded: 0 },
        clamav: { configured: clamav.isConfigured(), ok: false, infected: false },
        document: null,
    };

    let buf = null;
    try {
        buf = fs.readFileSync(filePath);
    } catch (err) {
        engines.yara.error = `could not read the file: ${err.message}`;
    }

    if (buf) {
        try {
            const loaded = yara.loadRules();
            const matches = yara.scanBuffer(buf, { rules: loaded.rules });
            engines.yara = {
                matches,
                highSeverity: matches.filter((m) => m.severity === 'high').map((m) => m.rule),
                rulesLoaded: loaded.rules.length,
                dir: loaded.dir,
                errors: loaded.errors,
            };
        } catch (err) {
            engines.yara = { matches: [], highSeverity: [], error: err.message };
        }

        try {
            engines.clamav = await clamav.scanBuffer(buf);
        } catch (err) {
            engines.clamav = { configured: clamav.isConfigured(), ok: false, reason: 'error', message: err.message };
        }
    }

    // Deep parsing only where the heuristics already identified the container.
    try {
        // The heuristics carry the sniffed type on meta.type (kind is the
        // scanner kind, always "file").
        const kind = heuristic?.meta?.type || heuristic?.kind;
        if (kind === 'pdf' || kind === 'ole2') {
            engines.document = deepParse.analyzeDocument(filePath, kind);
        } else if (kind === 'zip') {
            const entries = heuristics.readZipEntries
                ? await heuristics.readZipEntries(filePath, fs.statSync(filePath).size)
                : null;
            engines.document = deepParse.analyzeDocument(filePath, 'zip', entries || []);
        }
    } catch (err) {
        engines.document = { kind: heuristic?.kind || null, facts: {}, signals: [], note: err.message };
    }

    // An archive is scanned file by file, with the caps in zipScan.js.
    if (heuristic?.meta?.type === 'zip') {
        try {
            engines.archive = await zipScan.scanArchive(filePath);
        } catch (err) {
            engines.archive = { ok: false, reason: err.message, files: [], refused: [] };
        }
    }

    return engines;
}

/**
 * Fold what the document actually does into the local score. A macro project
 * with an auto-exec entry point is not a "boolean detail" - it moves the score
 * the same way the other signals do, and the signals themselves are added so
 * the panel can show them next to the rest.
 */
function applyDocument(heuristic, document) {
    const signals = document?.signals || [];
    if (!signals.length) return heuristic;
    const thresholds = heuristic.thresholds || { suspicious: 40, malicious: 80 };
    const score = Math.min(100, (heuristic.score || 0) + signals.reduce((sum, s) => sum + (s.weight || 0), 0));
    const verdict = heuristic.verdict === 'malicious'
        ? 'malicious'
        : score >= thresholds.malicious
        ? 'malicious'
        : score >= thresholds.suspicious
        ? 'suspicious'
        : heuristic.verdict;
    const ids = new Set((heuristic.signals || []).map((s) => s.id));
    const added = signals.filter((s) => !ids.has(s.id));
    return {
        ...heuristic,
        score,
        verdict,
        signals: [...(heuristic.signals || []), ...added],
        summary: `${heuristic.summary || ''}${added.length ? ` Document detail added ${added.length} signal(s).` : ''}`.trim(),
    };
}

/** A YARA high-severity match or a ClamAV signature is a detection. */
function applyEngines(heuristic, engines) {
    const yaraHigh = engines?.yara?.highSeverity || [];
    if (engines?.clamav?.infected || yaraHigh.length) return 'malicious';
    // Anything malicious inside an archive makes the archive malicious: an
    // outer file that "looks fine" is exactly what a dropper wants you to think.
    const inner = engines?.archive?.files || [];
    const innerBad = inner.some((f) => f.verdict === 'malicious' || (f.children || []).some((c) => c.verdict === 'malicious'));
    if (innerBad) return 'malicious';
    if (inner.some((f) => f.verdict === 'suspicious') && heuristic.verdict !== 'malicious') return 'suspicious';
    if ((engines?.yara?.matches || []).length && heuristic.verdict === 'safe') return 'suspicious';
    return heuristic.verdict;
}

/**
 * POST /api/scan/file
 *
 * Order of work: hash, local analysis, stored report, VirusTotal. The local
 * analysis is what makes this useful with no key, a rate limit, or an outage -
 * those three used to end the scan with an error and nothing else.
 *
 * Answers:
 *   200  a finished verdict (cached, VirusTotal knew the hash, or heuristics only)
 *   202  uploaded and analysing: poll /file/:id
 *   4xx/5xx  the upload itself failed
 */
const scanFile = async (req, res) => {
    // Wall clock from the request to the stored report, so the history table can
    // show how long a scan actually took instead of guessing.
    const startedAt = Date.now();
    if (!req.file) return res.status(400).json({ error: 'No file uploaded', code: 'NO_FILE' });

    const filePath = req.file.path;
    const userId = req.user?.id || req.userId;

    const heuristic = await runHeuristics(filePath, req.file.originalname);

    try {
        const hash = await computeFileHash(filePath);
        const engines = await runLocalEngines(filePath, heuristic, hash);
        // MalwareBazaar's recent list needs no key: a hit here is a detection
        // with nothing configured at all.
        engines.malwareBazaar = await malwareBazaar.lookup(hash).catch(() => ({ hit: false, available: false }));
        // Mutated in place so every response below carries the document signals.
        Object.assign(heuristic, applyDocument(heuristic, engines.document));
        const localVerdict = engines.malwareBazaar.hit ? 'malicious' : applyEngines(heuristic, engines);
        const extra = { engines, document: engines.document, archive: engines.archive || null };
        console.log(`[SCAN] File scan: ${req.file.originalname} (${hash.slice(0, 12)}…) local score ${heuristic.score}`);

        // 1. A finished report for the same bytes, within the cache window.
        const since = new Date(Date.now() - CACHE_HOURS * 60 * 60 * 1000);
        const cached = await ScanReport.findOne({
            type: 'file',
            hash,
            verdict: { $ne: 'unknown' },
            createdAt: { $gte: since },
        }).sort({ createdAt: -1 });

        if (cached) {
            cleanup(filePath);
            return res.json({
                id: cached._id,
                verdict: cached.verdict,
                result: cached.result,
                hash,
                heuristics: heuristic,
                ...extra,
                virusTotal: cached.details?.virusTotal || 'cached-report',
                warnings: [],
                cached: true,
                scannedAt: cached.createdAt,
            });
        }

        // 2. No key at all: the local analysis still answers.
        if (!vt.isConfigured()) {
            const { virusTotal, warning } = vtUnavailable('not_configured');
            const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
                userId,
                type: 'file',
                target: req.file.originalname,
                hash,
                result: null,
                verdict: localVerdict,
                details: { heuristics: heuristic, virusTotal, analysisId: null, engines, archive: engines.archive || null },
            });
            cleanup(filePath);
            return res.json({
                id: doc._id,
                verdict: localVerdict,
                result: null,
                hash,
                heuristics: heuristic,
                virusTotal,
                ...extra,
                warnings: [warning],
            });
        }

        // 3. VirusTotal may already know this hash: instant, no quota spent.
        let vtKnown = null;
        try {
            vtKnown = await vt.lookupHash(hash);
        } catch (err) {
            if (!(err instanceof vt.VirusTotalError)) throw err;
            const { virusTotal, warning } = vtUnavailable(err.kind);
            const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
                userId, type: 'file', target: req.file.originalname, hash, result: null,
                verdict: localVerdict,
                details: { heuristics: heuristic, virusTotal, engines },
            });
            cleanup(filePath);
            return res.json({
                id: doc._id, verdict: localVerdict, result: null, hash,
                heuristics: heuristic, virusTotal, ...extra, warnings: [warning],
            });
        }

        if (vtKnown) {
            const vtVerdict = parseVtFileVerdict(vtKnown);
            const combined = heuristics.combineVerdicts({ vtVerdict, vtAvailable: true, heuristic, yara: engines?.yara, clamav: engines?.clamav });
            const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
                userId, type: 'file', target: req.file.originalname, hash,
                result: vtKnown, verdict: combined.verdict,
                details: { heuristics: heuristic, virusTotal: 'clean', vtVerdict, disagreement: combined.disagreement, engines },
            });
            cleanup(filePath);
            return res.json({
                id: doc._id,
                verdict: combined.verdict,
                result: vtKnown,
                hash,
                heuristics: heuristic,
                ...extra,
                virusTotal: vtVerdict,
                disagreement: combined.disagreement,
                warnings: combined.notes,
                cached: true,
                scannedAt: doc.createdAt,
            });
        }

        // 4. Upload and hand back a job to poll.
        let analysisId = null;
        try {
            const uploadRes = await vt.uploadFile(filePath);
            analysisId = uploadRes?.data?.id || uploadRes?.id;
        } catch (err) {
            if (!(err instanceof vt.VirusTotalError)) throw err;
            const { virusTotal, warning } = vtUnavailable(err.kind);
            const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
                userId, type: 'file', target: req.file.originalname, hash, result: null,
                verdict: localVerdict,
                details: { heuristics: heuristic, virusTotal, engines },
            });
            cleanup(filePath);
            return res.json({
                id: doc._id, verdict: localVerdict, result: null, hash,
                heuristics: heuristic, virusTotal, ...extra, warnings: [warning],
            });
        }
        cleanup(filePath);

        if (!analysisId) {
            return res.status(502).json({
                error: 'VirusTotal accepted the upload but did not return an analysis. Try again.',
                code: 'VT_NO_ANALYSIS',
                heuristics: heuristic,
            });
        }

        // The local engines have already answered, even though VirusTotal has
        // not: a signature, a high rule, a blocklist hit or a malicious file
        // inside the archive is a verdict now, not in two minutes.
        const localHit =
            engines.clamav?.infected ||
            engines.yara?.highSeverity?.length ||
            engines.malwareBazaar?.hit ||
            (engines.archive?.files || []).some((f) => f.verdict === 'malicious');

        const doc = await ScanReport.create({ durationMs: Date.now() - startedAt,
            userId,
            type: 'file',
            target: req.file.originalname,
            hash,
            result: null,
            details: { analysisId, pending: true, attempts: 0, heuristics: heuristic, virusTotal: 'analysing', engines },
            verdict: localHit ? 'malicious' : 'unknown',
        });

        return res.status(202).json({
            id: doc._id,
            status: 'analysing',
            code: 'SCAN_ANALYSING',
            analysisId,
            hash,
            target: req.file.originalname,
            verdict: localHit ? 'malicious' : 'unknown',
            heuristics: heuristic,
            ...extra,
            message: 'VirusTotal is analysing this file. A file it has not seen before usually takes 30 seconds to a few minutes.',
        });
    } catch (err) {
        console.error('[SCAN] Error during file scan:', err.message);
        cleanup(filePath);
        res.status(500).json({ error: 'File scan failed', code: 'SCAN_FAILED', details: err.message, heuristics: heuristic });
    }
};

/**
 * GET /api/scan/file/:id
 *
 * One check per call, so the client's poll drives the wait and can show how many
 * attempts it has made. 202 while VirusTotal is still working, 200 once there is
 * a verdict to report.
 */
const scanFileStatus = async (req, res) => {
    try {
        const doc = await ScanReport.findOne({ _id: req.params.id, userId: req.user?.id || req.userId });
        if (!doc) return res.status(404).json({ error: 'Scan not found', code: 'SCAN_NOT_FOUND' });

        const heuristic = doc.details?.heuristics || null;

        if (doc.verdict !== 'unknown') {
            return res.json({
                id: doc._id, status: 'complete', verdict: doc.verdict, result: doc.result,
                target: doc.target, heuristics: heuristic,
                virusTotal: doc.details?.vtVerdict || 'clean',
                warnings: [],
            });
        }

        const analysisId = doc.details?.analysisId;
        if (!analysisId) {
            return res.json({ id: doc._id, status: 'complete', verdict: doc.verdict, result: doc.result, target: doc.target, heuristics: heuristic });
        }

        const analysis = await vt.getAnalysis(analysisId);
        const engines = doc.details?.engines || null;
        const status = analysis?.data?.attributes?.status;
        const attempts = Number(doc.details?.attempts || 0) + 1;

        if (status === 'completed') {
            const vtVerdict = parseVtFileVerdict(analysis);
            const combined = heuristics.combineVerdicts({ vtVerdict, vtAvailable: true, heuristic, yara: engines?.yara, clamav: engines?.clamav });
            doc.result = analysis;
            doc.verdict = combined.verdict;
            doc.details = {
                ...(doc.details || {}),
                pending: false,
                attempts,
                vtVerdict,
                // Keep the engine state on the report so a cached answer says
                // where its verdict came from instead of "analysing" forever.
                virusTotal: vtVerdict,
                disagreement: combined.disagreement,
            };
            // The scan began when the report was created, so that is what the
            // duration is measured from, not this poll.
            doc.durationMs = Date.now() - new Date(doc.createdAt).getTime();
            doc.markModified('details');
            await doc.save();
            return res.json({
                id: doc._id,
                status: 'complete',
                verdict: combined.verdict,
                result: analysis,
                target: doc.target,
                heuristics: heuristic,
                engines,
                document: engines?.document || null,
                virusTotal: vtVerdict,
                disagreement: combined.disagreement,
                warnings: combined.notes,
            });
        }

        doc.details = { ...(doc.details || {}), attempts };
        doc.markModified('details');
        await doc.save();

        return res.status(202).json({
            id: doc._id,
            status: 'analysing',
            stage: status || 'queued',
            attempts,
            target: doc.target,
            heuristics: heuristic,
            message: 'VirusTotal is still analysing this file.',
        });
    } catch (err) {
        if (err && err.name === 'VirusTotalError') {
            console.error(`[SCAN] Poll failed: VirusTotal ${err.kind}`);
            return res.status(err.status || 502).json({
                error:
                    err.kind === 'rate_limited'
                        ? 'VirusTotal is rate limiting this server. The scan is still queued there; try again in a minute.'
                        : 'VirusTotal could not be reached while checking the result. Try again.',
                code: err.kind === 'rate_limited' ? 'VT_RATE_LIMITED' : 'VT_UPSTREAM',
                retryAfterSeconds: err.kind === 'rate_limited' ? 60 : undefined,
            });
        }
        console.error('[SCAN] Status error:', err.message);
        res.status(500).json({ error: 'Could not check the scan', code: 'SCAN_STATUS_FAILED' });
    }
};

module.exports = { scanFile, scanFileStatus };
